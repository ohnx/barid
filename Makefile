INCLUDES+=-Iinclude/ -Idist/mbedtls/include -Idist/inih -Idist/libspf2/src/include
LIBS=-lpthread -Ldist/ -lmbedtls -lmbedcrypto -lmbedx509 -linih -lspf2 -l:libresolv.a
CFLAGS+=$(INCLUDES) -Wall -Werror -Wextra -std=c99 -pedantic -D_DEFAULT_SOURCE -D_GNU_SOURCE
CFLAGS+=-DUSE_PTHREADS

OBJ=objs/server.o objs/logger.o objs/networker.o objs/serworker.o objs/net.o
OBJ+=objs/smtp.o objs/mail.o objs/mail_serialize.o
OUTPUT=barid

default: $(OUTPUT)

################################################################################
#                                SOURCES STUFF                                 #
################################################################################

dist/libmbedtls.a:
	-@git submodule update --init --recursive
	cd dist/mbedtls; scripts/config.pl set MBEDTLS_THREADING_C; scripts/config.pl set MBEDTLS_THREADING_PTHREAD;
	$(MAKE) lib -C dist/mbedtls
	cp dist/mbedtls/library/*.a dist/

dist/libspf2.a:
	-@git submodule update --init --recursive
	cd dist/libspf2; ./configure
	$(MAKE) -C dist/libspf2
	cp dist/libspf2/src/libspf2/.libs/libspf2.a dist/

dist/libinih.a:
	-@git submodule update --init --recursive
	cd dist/inih; $(CC) -c -o ini.o ini.c $(CFLAGS) $(EXTRA)
	ar rcs dist/libinih.a dist/inih/ini.o

# every object depends on every header: struct layouts are shared
objs/%.o: src/%.c $(wildcard include/*.h)
	@mkdir -p objs/
	$(CC) -c -o $@ $< $(CFLAGS) $(EXTRA)

$(OUTPUT): dist/libmbedtls.a dist/libspf2.a dist/libinih.a $(OBJ)
	$(CC) $(OBJ) -o $@ $(LIBS) $(CFLAGS)

.PHONY: debug
debug: CFLAGS += -g -O0
debug: $(OUTPUT)
debug: CFLAGS+=-g -O0 -DUSE_PTHREADS -DDEBUG

################################################################################
#                                   FUZZING                                    #
################################################################################
# libFuzzer harnesses (needs clang with libFuzzer); see fuzz/README.md

FUZZ_CC?=clang
FUZZ_FLAGS?=-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined
# shrink protocol limits so their edge cases are reachable with small inputs;
# build with FUZZ_LIMITS= to fuzz with the real limits
FUZZ_LIMITS?=-DLARGEBUF=128 -DMAIL_MAX_TO_C=512 -DMAIL_MAX_DATA_C=2048
FUZZ_OBJ=$(patsubst objs/%.o,objs/fuzz/%.o,$(filter-out objs/server.o,$(OBJ)))
SPF_SRC=$(filter-out %/spf_win32.c %/spf_dns_windns.c,$(wildcard dist/libspf2/src/libspf2/spf_*.c))

objs/fuzz/%.o: src/%.c $(wildcard include/*.h)
	@mkdir -p objs/fuzz/
	$(FUZZ_CC) -c -o $@ $< $(CFLAGS) $(FUZZ_FLAGS) $(FUZZ_LIMITS) -fsanitize=fuzzer-no-link

fuzz/fuzz_smtp: fuzz/fuzz_smtp.c $(FUZZ_OBJ) dist/libmbedtls.a dist/libspf2.a dist/libinih.a
	$(FUZZ_CC) -o $@ $< $(FUZZ_OBJ) $(CFLAGS) $(FUZZ_FLAGS) $(FUZZ_LIMITS) \
		-fsanitize=fuzzer -Wl,--wrap=mail_serialize_mbox $(LIBS)

# libspf2 is compiled from source here so the fuzzer gets coverage inside it
fuzz/fuzz_spf: fuzz/fuzz_spf.c dist/libspf2.a
	$(FUZZ_CC) -o $@ $< $(SPF_SRC) -w -include string.h -DHAVE_CONFIG_H -Idist/libspf2 \
		-Idist/libspf2/src/include -Idist/libspf2/src/libspf2 \
		$(FUZZ_FLAGS) -fsanitize=fuzzer -l:libresolv.a

.PHONY: fuzz
fuzz: fuzz/fuzz_smtp fuzz/fuzz_spf

.PHONY: clean
clean:
	-rm -f $(OBJ)
	-rm -f $(OUTPUT)
	-rm -rf objs/fuzz fuzz/fuzz_smtp fuzz/fuzz_spf
