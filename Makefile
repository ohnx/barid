# libspf2's headers have an extra ';' that -pedantic rejects; -isystem keeps
# that from failing the build
INCLUDES+=-Iinclude/ -Idist/mbedtls/include -Idist/inih -isystem dist/libspf2/src/include
LIBS=-lpthread -Ldist/ -lmbedtls -lmbedcrypto -lmbedx509 -linih -lspf2 -l:libresolv.a
CFLAGS+=$(INCLUDES) -Wall -Werror -Wextra -std=c99 -pedantic -D_DEFAULT_SOURCE -D_GNU_SOURCE
# hardening for the server build (make HARDEN= HARDEN_LD= to turn it off)
HARDEN?=-O2 -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
HARDEN_LD?=-Wl,-z,relro -Wl,-z,now

OBJ=objs/server.o objs/logger.o objs/networker.o objs/serworker.o objs/net.o
OBJ+=objs/smtp.o objs/mail.o objs/mail_serialize.o objs/spfcheck.o objs/forward.o
OUTPUT=barid

default: $(OUTPUT)

################################################################################
#                                SOURCES STUFF                                 #
################################################################################

# the network workers share the TLS key, so mbed TLS needs its locks. nothing
# locks the table that it would otherwise keep with an EC key to go faster
dist/libmbedtls.a:
	-@git submodule update --init --recursive
	cd dist/mbedtls; scripts/config.pl set MBEDTLS_THREADING_C; scripts/config.pl set MBEDTLS_THREADING_PTHREAD; \
		scripts/config.pl set MBEDTLS_ECP_FIXED_POINT_OPTIM 0
	$(MAKE) lib -C dist/mbedtls
	cp dist/mbedtls/library/*.a dist/

# only the library: the bundled tools don't link against glibc >= 2.34.
# git doesn't keep timestamps, so first make the generated autotools files
# newer than their sources, or make tries to rerun automake. libspf2's
# config/depcomp is a symlink into an automake install, so don't use it.
dist/libspf2.a:
	-@git submodule update --init --recursive
	cd dist/libspf2; touch aclocal.m4; touch configure; touch config.h.in; \
		find . -name Makefile.in -exec touch {} +
	cd dist/libspf2; ./configure --disable-dependency-tracking
	$(MAKE) -C dist/libspf2/src/libreplace
	$(MAKE) -C dist/libspf2/src/libspf2
	cp dist/libspf2/src/libspf2/.libs/libspf2.a dist/

dist/libinih.a:
	-@git submodule update --init --recursive
	cd dist/inih; $(CC) -c -o ini.o ini.c $(CFLAGS) $(EXTRA)
	ar rcs dist/libinih.a dist/inih/ini.o

# every object depends on every header: struct layouts are shared
objs/%.o: src/%.c $(wildcard include/*.h)
	@mkdir -p objs/
	$(CC) -c -o $@ $< $(CFLAGS) $(HARDEN) $(EXTRA)

$(OUTPUT): dist/libmbedtls.a dist/libspf2.a dist/libinih.a $(OBJ)
	$(CC) $(OBJ) -o $@ $(LIBS) $(CFLAGS) $(HARDEN) $(HARDEN_LD)

.PHONY: debug
debug: HARDEN=
debug: CFLAGS += -g -O0
debug: $(OUTPUT)
debug: CFLAGS+=-g -O0 -DDEBUG

################################################################################
#                                   FUZZING                                    #
################################################################################
# libFuzzer harnesses (needs clang with libFuzzer); see fuzz/README.md

FUZZ_CC?=clang
FUZZ_FLAGS?=-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined
# shrink protocol limits so their edge cases are reachable with small inputs;
# build with FUZZ_LIMITS= to fuzz with the real limits
FUZZ_LIMITS?=-DLARGEBUF=128 -DMAIL_MAX_TO_C=512 -DMAIL_MAX_DATA_C=2048
# what fuzz_forward and fuzz_smtp replace with their own versions
FUZZ_WRAP=connect send recv getsockname
fuzz/fuzz_smtp: FUZZ_WRAP+=mail_serialize_mbox net_sssl mbedtls_ssl_read mbedtls_ssl_write \
	mbedtls_ssl_check_pending time getnameinfo
FUZZ_OBJ=$(patsubst objs/%.o,objs/fuzz/%.o,$(filter-out objs/server.o,$(OBJ)))
SPF_SRC=$(filter-out %/spf_win32.c %/spf_dns_windns.c,$(wildcard dist/libspf2/src/libspf2/spf_*.c))

objs/fuzz/%.o: src/%.c $(wildcard include/*.h)
	@mkdir -p objs/fuzz/
	$(FUZZ_CC) -c -o $@ $< $(CFLAGS) $(FUZZ_FLAGS) $(FUZZ_LIMITS) -fsanitize=fuzzer-no-link

fuzz/fuzz_smtp fuzz/fuzz_forward: %: %.c $(FUZZ_OBJ) dist/libmbedtls.a dist/libspf2.a dist/libinih.a
	$(FUZZ_CC) -o $@ $< $(FUZZ_OBJ) $(CFLAGS) $(FUZZ_FLAGS) $(FUZZ_LIMITS) \
		-fsanitize=fuzzer $(addprefix -Wl$(comma)--wrap=,$(FUZZ_WRAP)) $(LIBS)
comma=,

# libspf2 is compiled from source here so the fuzzer gets coverage inside it
# (fuzz/spf.ignorelist: known, harmless undefined behaviour in libspf2)
fuzz/fuzz_spf: fuzz/fuzz_spf.c src/spfcheck.c include/spfcheck.h fuzz/spf.ignorelist dist/libspf2.a
	$(FUZZ_CC) -o $@ $< src/spfcheck.c $(SPF_SRC) -w -include string.h -DHAVE_CONFIG_H \
		-Iinclude -Idist/libspf2 -Idist/libspf2/src/include -Idist/libspf2/src/libspf2 \
		$(FUZZ_FLAGS) -fsanitize-ignorelist=fuzz/spf.ignorelist -fsanitize=fuzzer \
		-Wl,--wrap=res_nquery -l:libresolv.a

.PHONY: fuzz
fuzz: fuzz/fuzz_smtp fuzz/fuzz_forward fuzz/fuzz_spf

.PHONY: clean
clean:
	-rm -f $(OBJ)
	-rm -f $(OUTPUT)
	-rm -rf objs/fuzz fuzz/fuzz_smtp fuzz/fuzz_forward fuzz/fuzz_spf
