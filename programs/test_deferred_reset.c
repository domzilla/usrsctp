/*
 * Copyright (C) 2026 Dominic Rodemer
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.	IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Checks what happens to data that arrives while a stream reset is deferred.
 *
 * An outgoing stream reset request of the peer has to wait until all data up
 * to its last assigned TSN has arrived (RFC 6525, section 5.2.2). The messages
 * after that TSN are parked meanwhile and have to be released as if there had
 * been no reset. The peer is simulated, so that every packet, its order and
 * its loss are under control.
 *
 * Usage: test_deferred_reset
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <usrsctp.h>
#include "programs_helper.h"

#define PORT 5000
#define PEER_TAG 0x01020304
#define FIRST_TSN 1000
#define STREAMS 16
#define TIMEOUT_MS 500

#define CHUNK_DATA 0
#define CHUNK_INIT 1
#define CHUNK_INIT_ACK 2
#define CHUNK_ABORT 6
#define CHUNK_COOKIE_ECHO 10
#define CHUNK_COOKIE_ACK 11
#define CHUNK_RE_CONFIG 130
#define CHUNK_FORWARD_TSN 192

#define PARAM_OUT_RESET 13
#define PARAM_RESET_RESPONSE 16
#define RESET_PERFORMED 1
#define RESET_IN_PROGRESS 6

#define ORDERED 0x03
#define UNORDERED 0x07

/* The endpoint under test and what it sent to the simulated peer */
struct endpoint {
	struct socket *sock;
	uint32_t tag;
	volatile int got_init, got_cookie_echo, aborted;
	volatile int reset_result;
	uint32_t reset_seq;
	char received[64];
};

static struct endpoint *ep;

static uint16_t
get16(const uint8_t *p)
{
	return ((uint16_t)((p[0] << 8) | p[1]));
}

static uint32_t
get32(const uint8_t *p)
{
	return (((uint32_t)get16(p) << 16) | get16(p + 2));
}

static uint8_t *
put16(uint8_t *p, uint16_t value)
{
	p[0] = (uint8_t)(value >> 8);
	p[1] = (uint8_t)value;
	return (p + 2);
}

static uint8_t *
put32(uint8_t *p, uint32_t value)
{
	return (put16(put16(p, (uint16_t)(value >> 16)), (uint16_t)value));
}

/* Notes what matters of the endpoint's packets, the peer answers from main() */
static int
conn_output(void *addr, void *buf, size_t length, uint8_t tos, uint8_t set_df)
{
	struct endpoint *from = addr;
	const uint8_t *packet = buf, *chunk;
	size_t offset, chunk_length;

	(void)tos;
	(void)set_df;
	for (offset = 12; offset + 4 <= length; offset += (chunk_length + 3) & ~(size_t)3) {
		chunk = packet + offset;
		chunk_length = get16(chunk + 2);
		if (chunk_length < 4 || offset + chunk_length > length) {
			break;
		}
		switch (chunk[0]) {
		case CHUNK_INIT:
			from->tag = get32(chunk + 4);
			from->got_init = 1;
			break;
		case CHUNK_COOKIE_ECHO:
			from->got_cookie_echo = 1;
			break;
		case CHUNK_ABORT:
			from->aborted = 1;
			break;
		case CHUNK_RE_CONFIG:
			if (chunk_length >= 16 && get16(chunk + 4) == PARAM_RESET_RESPONSE) {
				from->reset_result = (int)get32(chunk + 12);
			}
			break;
		}
	}
	return (0);
}

static void
send_chunk(uint8_t type, uint8_t flags, const uint8_t *value, size_t length)
{
	uint8_t packet[256], *p = packet;

	memset(packet, 0, sizeof(packet));
	p = put16(p, PORT);
	p = put16(p, PORT);
	p = put32(p, ep->tag);
	p = put32(p, 0); /* checksum, not checked */
	*p++ = type;
	*p++ = flags;
	p = put16(p, (uint16_t)(length + 4));
	memcpy(p, value, length);
	usrsctp_conninput(ep, packet, 16 + ((length + 3) & ~(size_t)3), 0);
}

static void
send_data(uint32_t tsn, uint16_t sid, uint16_t ssn, uint8_t flags, char payload)
{
	uint8_t value[13], *p = value;

	p = put32(p, FIRST_TSN + tsn);
	p = put16(p, sid);
	p = put16(p, ssn);
	p = put32(p, 0);
	*p = (uint8_t)payload;
	send_chunk(CHUNK_DATA, flags, value, sizeof(value));
}

/* Requests to reset the peer's outgoing stream, whose last message has the TSN */
static void
send_reset(uint16_t sid, uint32_t last_tsn)
{
	uint8_t value[18], *p = value;

	ep->reset_result = -1;
	p = put16(p, PARAM_OUT_RESET);
	p = put16(p, sizeof(value));
	p = put32(p, FIRST_TSN + ep->reset_seq++);
	p = put32(p, 0);
	p = put32(p, FIRST_TSN + last_tsn);
	put16(p, sid);
	send_chunk(CHUNK_RE_CONFIG, 0, value, sizeof(value));
}

/* Skips the TSNs up to the given one, which contain the given messages of the streams 0 and 1 */
static void
send_forward_tsn(uint32_t tsn, uint16_t ssn_0, uint16_t ssn_1)
{
	uint8_t value[12], *p = value;

	p = put32(p, FIRST_TSN + tsn);
	p = put16(p, 0);
	p = put16(p, ssn_0);
	p = put16(p, 1);
	put16(p, ssn_1);
	send_chunk(CHUNK_FORWARD_TSN, 0, value, sizeof(value));
}

static int
wait_for(const volatile int *value, int expected)
{
	int ms;

	for (ms = 0; *value != expected && ms < TIMEOUT_MS; ms++) {
		usleep(1000);
	}
	return (*value == expected);
}

static void
connect_endpoint(void)
{
	static const uint8_t extensions[] = { CHUNK_RE_CONFIG, CHUNK_FORWARD_TSN };
	struct sockaddr_conn sconn;
	struct sctp_assoc_value reset;
	struct linger linger;
	uint8_t value[64], *p = value;

	ep = calloc(1, sizeof(*ep));
	usrsctp_register_address(ep);
	if ((ep->sock = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, NULL, NULL, 0, NULL)) == NULL) {
		perror("usrsctp_socket");
		exit(EXIT_FAILURE);
	}
	usrsctp_set_non_blocking(ep->sock, 1);
	linger.l_onoff = 1;
	linger.l_linger = 0;
	usrsctp_setsockopt(ep->sock, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
	reset.assoc_id = SCTP_ALL_ASSOC;
	reset.assoc_value = SCTP_ENABLE_RESET_STREAM_REQ;
	if (usrsctp_setsockopt(ep->sock, IPPROTO_SCTP, SCTP_ENABLE_STREAM_RESET, &reset, sizeof(reset)) < 0) {
		perror("SCTP_ENABLE_STREAM_RESET");
		exit(EXIT_FAILURE);
	}
	memset(&sconn, 0, sizeof(sconn));
	sconn.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	sconn.sconn_len = sizeof(sconn);
#endif
	sconn.sconn_port = htons(PORT);
	sconn.sconn_addr = ep;
	if (usrsctp_bind(ep->sock, (struct sockaddr *)&sconn, sizeof(sconn)) < 0 ||
	    (usrsctp_connect(ep->sock, (struct sockaddr *)&sconn, sizeof(sconn)) < 0 && errno != EINPROGRESS)) {
		perror("connect");
		exit(EXIT_FAILURE);
	}

	if (wait_for(&ep->got_init, 1)) {
		p = put32(p, PEER_TAG);
		p = put32(p, 1024 * 1024);
		p = put16(p, STREAMS);
		p = put16(p, STREAMS);
		p = put32(p, FIRST_TSN);
		p = put16(p, 7); /* state cookie */
		p = put16(p, 8);
		p = put32(p, 0);
		p = put16(p, 0x8008); /* supported extensions */
		p = put16(p, 4 + sizeof(extensions));
		memcpy(p, extensions, sizeof(extensions));
		p = put16(p + sizeof(extensions), 0);
		p = put16(p, 0xc000); /* FORWARD-TSN supported */
		p = put16(p, 4);
		send_chunk(CHUNK_INIT_ACK, 0, value, (size_t)(p - value));
	}
	if (!wait_for(&ep->got_cookie_echo, 1)) {
		fprintf(stderr, "Association not established\n");
		exit(EXIT_FAILURE);
	}
	send_chunk(CHUNK_COOKIE_ACK, 0, value, 0);
}

/* Closes the endpoint and compares the payloads it delivered, in order */
static int
finish(const char *name, int passed, const char *expected)
{
	struct sockaddr_conn from;
	struct sctp_rcvinfo rcvinfo;
	socklen_t fromlen, infolen;
	unsigned int infotype;
	size_t count = 0;
	char buffer[256];
	ssize_t n;
	int flags;

	do {
		fromlen = (socklen_t)sizeof(from);
		infolen = (socklen_t)sizeof(rcvinfo);
		flags = 0;
		n = usrsctp_recvv(ep->sock, buffer, sizeof(buffer), (struct sockaddr *)&from, &fromlen,
		    &rcvinfo, &infolen, &infotype, &flags);
		if (n == 1 && count < sizeof(ep->received) - 1) {
			ep->received[count++] = buffer[0];
		}
	} while (n > 0);
	if (ep->aborted || strcmp(ep->received, expected) != 0) {
		passed = 0;
	}
	printf("%s: %s (received \"%s\", expected \"%s\", reset result %d%s)\n", passed ? "PASS" : "FAIL", name,
	    ep->received, expected, ep->reset_result, ep->aborted ? ", association aborted" : "");
	usrsctp_close(ep->sock);
	usrsctp_deregister_address(ep);
	return (passed);
}

/* The lost message arrives after the reset request and nothing follows it */
static int
test_gap_filled(void)
{
	int passed;

	connect_endpoint();
	send_data(1, 0, 1, ORDERED, 'b');
	send_reset(0, 1);
	passed = wait_for(&ep->reset_result, RESET_IN_PROGRESS);
	send_data(0, 0, 0, ORDERED, 'a');
	passed &= wait_for(&ep->reset_result, RESET_PERFORMED);
	send_data(2, 0, 0, ORDERED, 'c');
	return (finish("gap filled", passed, "abc"));
}

/* The peer repeats a deferred request with a new sequence number */
static int
test_repeated_request(void)
{
	int passed;

	connect_endpoint();
	send_data(1, 0, 1, ORDERED, 'b');
	send_reset(0, 1);
	send_reset(0, 1);
	passed = wait_for(&ep->reset_result, RESET_IN_PROGRESS);
	send_data(0, 0, 0, ORDERED, 'a');
	send_reset(0, 1);
	passed &= wait_for(&ep->reset_result, RESET_PERFORMED);
	send_data(2, 0, 0, ORDERED, 'c');
	return (finish("repeated request", passed, "abc"));
}

/* Ordered messages of another stream are parked */
static int
test_ordered(void)
{
	int passed;

	connect_endpoint();
	send_reset(0, 0);
	send_data(1, 1, 0, ORDERED, 'b');
	send_data(2, 1, 1, ORDERED, 'c');
	send_data(0, 0, 0, ORDERED, 'a');
	passed = wait_for(&ep->reset_result, RESET_PERFORMED);
	send_data(3, 1, 2, ORDERED, 'd');
	return (finish("ordered", passed, "abcd"));
}

/* Unordered messages, whose stream sequence number has no meaning, are parked */
static int
test_unordered(void)
{
	int passed;

	connect_endpoint();
	send_reset(0, 0);
	send_data(1, 1, 0, UNORDERED, 'b');
	send_data(2, 1, 0, UNORDERED, 'c');
	send_data(3, 1, 0, UNORDERED, 'd');
	send_data(0, 0, 0, ORDERED, 'a');
	passed = wait_for(&ep->reset_result, RESET_PERFORMED);
	send_data(4, 1, 0, UNORDERED, 'e');
	send_data(5, 1, 0, ORDERED, 'f');
	return (finish("unordered", passed, "abcdef"));
}

/* The peer gives up on the message the reset waits for and on one that follows a parked message */
static int
test_skipped(void)
{
	int passed;

	connect_endpoint();
	send_reset(0, 0);
	send_data(1, 1, 0, ORDERED, 'a');
	send_forward_tsn(2, 0, 1);
	passed = wait_for(&ep->reset_result, RESET_PERFORMED);
	send_data(3, 1, 2, ORDERED, 'b');
	send_data(4, 0, 0, ORDERED, 'c');
	return (finish("skipped", passed, "abc"));
}

int
main(void)
{
	int passed = 1;

	setvbuf(stdout, NULL, _IONBF, 0);
	usrsctp_init(0, conn_output, debug_printf_stack);
	usrsctp_sysctl_set_sctp_ecn_enable(0);
	usrsctp_enable_crc32c_offload();
	passed &= test_gap_filled();
	passed &= test_repeated_request();
	passed &= test_ordered();
	passed &= test_unordered();
	passed &= test_skipped();
	while (usrsctp_finish() != 0) {
		usleep(100000);
	}
	return (passed ? EXIT_SUCCESS : EXIT_FAILURE);
}
