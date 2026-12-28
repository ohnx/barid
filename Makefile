# libspf2's headers have an extra ';' that -pedantic rejects; -isystem keeps
# that from failing the build
INCLUDES+=-Iinclude/ $(MBED_INCLUDES) -Idist/inih -isystem dist/libspf2/src/include
LIBS=-lpthread -Ldist/ -lmbedtls -linih -lspf2 -lresolv
CFLAGS+=$(INCLUDES) -Wall -Werror -Wextra -std=c99 -pedantic -D_DEFAULT_SOURCE -D_GNU_SOURCE
# hardening for the server build, and the libraries in it (make HARDEN=
# HARDEN_LD= to turn it off). the sections are there to leave out all functions
# that nothing calls
HARDEN?=-O2 -fPIE -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -ffunction-sections -fdata-sections
HARDEN_LD?=-pie -Wl,-z,relro -Wl,-z,now -Wl,--gc-sections
# (not changed by make debug: the libraries stay when barid gets built again)
HARDEN_LIBS:=$(HARDEN)

OBJ=objs/server.o objs/logger.o objs/networker.o objs/serworker.o objs/net.o
OBJ+=objs/smtp.o objs/mail.o objs/mail_serialize.o objs/spfcheck.o objs/forward.o
OUTPUT=barid
DIST=dist/libmbedtls.a dist/libspf2.a dist/libinih.a

default: $(OUTPUT)

################################################################################
#                                SOURCES STUFF                                 #
################################################################################

# once for all of the libraries, which make -j builds at the same time
MBED_CONFIG=dist/barid_tls_config.h dist/barid_crypto_config.h
objs/submodules: .gitmodules $(MBED_CONFIG)
	-@git submodule update --init --recursive
	@mkdir -p objs/ && touch $@

# compiled here rather than with cmake, and only what barid needs (that is up to
# the two config files). a few of its source files have to be generated first,
# which takes perl, and python3 with jinja2 and jsonschema
MBED_CRYPTO=dist/mbedtls/tf-psa-crypto
MBED_DIRS=dist/mbedtls/library $(addprefix $(MBED_CRYPTO)/,core drivers/builtin/src extras platform utilities)
MBED_INCLUDES=$(addprefix -I,dist dist/mbedtls/include $(MBED_CRYPTO)/include $(MBED_CRYPTO)/drivers/builtin/include) \
	-DMBEDTLS_CONFIG_FILE='"barid_tls_config.h"' -DTF_PSA_CRYPTO_CONFIG_FILE='"barid_crypto_config.h"'

dist/libmbedtls.a: $(MBED_CONFIG) | objs/submodules
	cd dist/mbedtls && python3 framework/scripts/make_generated_files.py
	cd $(MBED_CRYPTO) && python3 framework/scripts/make_generated_files.py
	rm -rf objs/mbedtls && mkdir -p objs/mbedtls
	cd objs/mbedtls && $(CC) -c $(HARDEN_LIBS) $(patsubst %,../../%/*.c,$(MBED_DIRS)) \
		$(patsubst -I%,-I../../%,$(MBED_INCLUDES) $(addprefix -I,$(MBED_DIRS) $(MBED_CRYPTO)/dispatch))
	rm -f $@
	ar rcs $@ objs/mbedtls/*.o

# only the library: the bundled tools don't link against glibc >= 2.34.
# git doesn't keep timestamps, so first make the generated autotools files
# newer than their sources, or make tries to rerun automake. libspf2's
# config/depcomp is a symlink into an automake install, so don't use it. (but
# then nothing notices that a header or the flags have changed: always start over)
dist/libspf2.a: | objs/submodules
	cd dist/libspf2; touch aclocal.m4; touch configure; touch config.h.in; \
		find . -name Makefile.in -exec touch {} +
	cd dist/libspf2; ./configure --disable-dependency-tracking CFLAGS="-g $(HARDEN_LIBS)"
	$(MAKE) -C dist/libspf2/src clean
	$(MAKE) -C dist/libspf2/src/libreplace
	$(MAKE) -C dist/libspf2/src/libspf2
	cp dist/libspf2/src/libspf2/.libs/libspf2.a dist/

dist/libinih.a: | objs/submodules
	$(CC) -c -o objs/ini.o dist/inih/ini.c $(CFLAGS) $(HARDEN_LIBS) $(EXTRA)
	ar rcs $@ objs/ini.o

# every object depends on every header: struct layouts are shared. (and on the
# libraries, because their headers are there and up to date once they are)
objs/%.o: src/%.c $(wildcard include/*.h) $(DIST)
	@mkdir -p objs/
	$(CC) -c -o $@ $< $(CFLAGS) $(HARDEN) $(EXTRA)

$(OUTPUT): $(OBJ) $(DIST)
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
FUZZ_LIMITS?=-DLINEBUF=128 -DLARGEBUF=128 -DMAIL_MAX_TO_C=512 -DMAIL_MAX_DATA_C=1500
# what fuzz_forward and fuzz_smtp replace with their own versions
FUZZ_WRAP=connect send recv getsockname
fuzz/fuzz_smtp: FUZZ_WRAP+=mail_serialize_mbox net_sssl mbedtls_ssl_read mbedtls_ssl_write \
	mbedtls_ssl_check_pending time getnameinfo write
FUZZ_OBJ=$(patsubst objs/%.o,objs/fuzz/%.o,$(filter-out objs/server.o,$(OBJ)))
SPF_SRC=$(filter-out %/spf_win32.c %/spf_dns_windns.c,$(wildcard dist/libspf2/src/libspf2/spf_*.c))

objs/fuzz/%.o: src/%.c $(wildcard include/*.h) $(DIST)
	@mkdir -p objs/fuzz/
	$(FUZZ_CC) -c -o $@ $< $(CFLAGS) $(FUZZ_FLAGS) $(FUZZ_LIMITS) -fsanitize=fuzzer-no-link

fuzz/fuzz_smtp fuzz/fuzz_forward: %: %.c $(FUZZ_OBJ) $(DIST)
	$(FUZZ_CC) -o $@ $< $(FUZZ_OBJ) $(CFLAGS) $(FUZZ_FLAGS) $(FUZZ_LIMITS) \
		-fsanitize=fuzzer $(addprefix -Wl$(comma)--wrap=,$(FUZZ_WRAP)) $(LIBS)
comma=,

# libspf2 is compiled from source here so the fuzzer gets coverage inside it
# (fuzz/spf.ignorelist: known, harmless undefined behaviour in libspf2)
fuzz/fuzz_spf: fuzz/fuzz_spf.c src/spfcheck.c include/spfcheck.h fuzz/spf.ignorelist dist/libspf2.a
	$(FUZZ_CC) -o $@ $< src/spfcheck.c $(SPF_SRC) -w -include string.h -DHAVE_CONFIG_H \
		-Iinclude -Idist/libspf2 -Idist/libspf2/src/include -Idist/libspf2/src/libspf2 \
		$(FUZZ_FLAGS) -fsanitize-ignorelist=fuzz/spf.ignorelist -fsanitize=fuzzer \
		-Wl,--wrap=res_nquery -lresolv

.PHONY: fuzz
fuzz: fuzz/fuzz_smtp fuzz/fuzz_forward fuzz/fuzz_spf

.PHONY: clean
clean:
	-rm -f $(OBJ)
	-rm -f $(OUTPUT)
	-rm -rf objs/fuzz fuzz/fuzz_smtp fuzz/fuzz_forward fuzz/fuzz_spf
