CC      ?= gcc
CXX     ?= g++
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Wno-unused-parameter -D_POSIX_C_SOURCE=200809L
COMMON   = main.c hdav.c hdav_hash.c
HEADERS  = hdav.h hdav_backend.h hdav_hash.h

# libg2hec and NTL are built in place (see README); override on the command line
G2HEC_DIR ?= $(HOME)/libg2hec
NTL_DIR   ?= $(HOME)/ntl-5.5.2

.PHONY: all toy openssl g2hec test clean
all: toy

hdav_toy: $(COMMON) backend_toy.c $(HEADERS)
	$(CC) $(CFLAGS) -o $@ $(COMMON) backend_toy.c

hdav_openssl: $(COMMON) backend_openssl.c $(HEADERS)
	$(CC) $(CFLAGS) -Wno-deprecated-declarations -o $@ $(COMMON) backend_openssl.c -lcrypto

# functional tests + operation counts on a 62-bit toy group (no dependencies)
toy: hdav_toy
	./hdav_toy 200

# NIST P-256 + ECDSA stand-in group (needs libssl-dev)
openssl: hdav_openssl
	./hdav_openssl 1000

# genus-2 HECC via libg2hec (see g2hec_params.h)
g2hec: $(COMMON) backend_g2hec.cpp $(HEADERS)
	$(CC) $(CFLAGS) -c $(COMMON)
	$(CXX) -std=c++17 -O2 -Wno-deprecated-declarations -I$(G2HEC_DIR)/include -I$(NTL_DIR)/include -c backend_g2hec.cpp
	$(CXX) -o hdav_g2hec main.o hdav.o hdav_hash.o backend_g2hec.o \
	    $(G2HEC_DIR)/src/libg2hec.a $(NTL_DIR)/src/ntl.a -lgmp -lssl -lcrypto -lm
	./hdav_g2hec 1000

test: hdav_toy hdav_openssl
	./hdav_toy 50 && ./hdav_openssl 50

clean:
	rm -f hdav_toy hdav_openssl hdav_g2hec *.o
