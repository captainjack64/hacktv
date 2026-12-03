/* hacktv - Analogue video transmitter for the HackRF                    */
/*=======================================================================*/
/* Copyright 2026 Alex L. James                                          */
/* Copyright 2026 Philip Heron <phil@sanslogic.co.uk>                    */
/*                                                                       */
/* This program is free software: you can redistribute it and/or modify  */
/* it under the terms of the GNU General Public License as published by  */
/* the Free Software Foundation, either version 3 of the License, or     */
/* (at your option) any later version.                                   */
/*                                                                       */
/* This program is distributed in the hope that it will be useful,       */
/* but WITHOUT ANY WARRANTY; without even the implied warranty of        */
/* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         */
/* GNU General Public License for more details.                          */
/*                                                                       */
/* You should have received a copy of the GNU General Public License     */
/* along with this program.  If not, see <http://www.gnu.org/licenses/>. */

/* -=- BSB Eurocypher -=-
 *
 * The receiver derives each control word from four seed bytes in the ECM and
 * the conditional access frame count, using its built-in cipher block. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "video.h"
#include "mac.h"
#include "eurocypher.h"

/* Feedback polynomials of the two shift registers */
#define POLY_A     0x100D4E63
#define POLY_B     0x04C11DB7
#define POLY_B_ALT 0x0FC22F87

/* Truth tables of the 6-input S-boxes */
#define SBOX_1     0xDE21F58480BF0B76ULL
#define SBOX_2     0x4E8D36B867946279ULL
#define SBOX_3     0xD089BE5A3DCB5027ULL
#define SBOX_4     0xC731CE5272B806CFULL
#define SBOX_5_OUT 0xBF7CC80120916E7FULL
#define SBOX_5_FB  0x89F16F487662067EULL

#define CLOCKS_PER_BIT 62    /* Cipher clocks per output bit */
#define RUN_TICK       264   /* Cipher clocks per run counter step */
#define RUN_END        0xFF  /* Run counter value that ends a run */
#define FIRST_RUN_MODE 0x04  /* Run counter start value of the first run */

/* ECM flags: a control word can be derived for this and all later intervals */
#define ECM_FLAGS 0xE0

enum {
	JOB_IDLE,
	JOB_FIRST_RUN,
	JOB_SECOND_RUN,
	JOB_DONE,
};

/* Bit positions exchanged by each round of the shuffle */
static const uint8_t _shuffle_bit[32] = {
	 8, 16, 22, 30, 12, 27,  1, 17,
	23, 15, 29,  5, 25, 19,  9,  0,
	 7, 13, 24,  2,  3, 28, 10, 18,
	31, 11, 21,  6,  4, 26, 14, 20,
};

/* Run counter start value of the second run, selected by the first seed byte */
static const uint8_t _lut[128] = {
	0x0C, 0x9F, 0xE9, 0x0B, 0xA7, 0xF5, 0x50, 0xBC,
	0xB9, 0x78, 0x25, 0xFC, 0x5E, 0x6D, 0x7A, 0xB3,
	0x76, 0xD9, 0x56, 0xEB, 0x06, 0xCF, 0xA5, 0xA6,
	0x2A, 0x59, 0x81, 0xD2, 0xB4, 0x55, 0xC8, 0x99,
	0xC6, 0xBA, 0xAA, 0xC3, 0x6A, 0xB6, 0x03, 0x8B,
	0x84, 0x40, 0xD0, 0xB8, 0x1C, 0x3A, 0x41, 0x7E,
	0x3E, 0xA3, 0x09, 0xAC, 0xBE, 0x9D, 0x68, 0x69,
	0xD4, 0x0D, 0x47, 0xA0, 0x7F, 0x07, 0x98, 0x5D,
	0x91, 0x85, 0x6E, 0x90, 0x33, 0x80, 0xBB, 0x51,
	0x4C, 0xEE, 0x9E, 0x82, 0xCE, 0xE5, 0xF1, 0x42,
	0xED, 0x67, 0xC0, 0x70, 0x8C, 0x5F, 0x2D, 0x2E,
	0xA1, 0xC7, 0xFA, 0x62, 0x43, 0xBF, 0x5B, 0x18,
	0x58, 0x4F, 0x3B, 0x57, 0xE4, 0x46, 0x88, 0x05,
	0xFE, 0xB0, 0x60, 0x4B, 0x9C, 0xA9, 0xB1, 0xF2,
	0xAE, 0x2C, 0x8F, 0x3D, 0x54, 0x22, 0xDD, 0xE0,
	0x63, 0x93, 0xB7, 0x27, 0xF4, 0x8D, 0x16, 0xC9,
};

/* Key used in free access mode, XORed with the output of the first run.
 * The last byte is the XOR of the other seven */
static const uint8_t _free_access_mask[8] = {
	0x41, 'T', 'u', 'r', 'i', 'n', 'g', 0x72,
};

static inline uint8_t _bit(uint32_t v, uint8_t n)
{
	return((v >> n) & 1);
}

/* Look up one bit of a 6-input S-box */
static inline uint8_t _lookup(uint64_t table, uint8_t i0, uint8_t i1, uint8_t i2, uint8_t i3, uint8_t i4, uint8_t i5)
{
	return((table >> (i0 | i1 << 1 | i2 << 2 | i3 << 3 | i4 << 4 | i5 << 5)) & 1);
}

/* Return y if sel is set, otherwise z. Kept branch free for speed */
static inline uint8_t _mux(uint8_t sel, uint8_t y, uint8_t z)
{
	return(z ^ ((z ^ y) & (0u - sel)));
}

/* Feedback mask of a polynomial for a right shifting register */
static inline uint32_t _galois(uint32_t poly)
{
	return((poly >> 1) | 0x80000000);
}

/* Reverse the bits of a byte */
static uint8_t _rev(uint8_t v)
{
	v = (v >> 4) | (v << 4);
	v = ((v & 0xCC) >> 2) | ((v & 0x33) << 2);
	v = ((v & 0xAA) >> 1) | ((v & 0x55) << 1);
	
	return(v);
}

/* Advance the cipher by one clock */
static void _cipher_clock(eurocypher_asic_t *g)
{
	uint32_t a = g->a;
	uint32_t b = g->b;
	uint8_t q = g->sbox;
	uint8_t s1, s2, s3, s4, s5_out, s5_fb;
	uint8_t fb_a, fb_b;
	
	s1 = _lookup(SBOX_1,
		_bit(b, 10), _mux(_bit(a, 15), _bit(b, 24), _bit(b, 4)),
		_bit(b, 17), _bit(a, 7),
		_mux(_bit(b, 26), _bit(a, 17), _bit(a, 13)), _bit(a, 27)
	);
	
	s2 = _lookup(SBOX_2,
		_bit(b, 30), _mux(_bit(a, 9), _bit(b, 7), _bit(b, 15)),
		_bit(b, 20), _bit(a, 1),
		_mux(_bit(b, 11), _bit(a, 18), _bit(a, 22)), _bit(a, 30)
	);
	
	s3 = _lookup(SBOX_3,
		_bit(b, 8), _mux(_bit(a, 3), _bit(b, 27), _bit(b, 18)),
		_bit(b, 23), _bit(a, 20),
		_mux(_bit(b, 5), _bit(a, 28), _bit(a, 14)), _bit(a, 10)
	);
	
	s4 = _lookup(SBOX_4,
		_bit(b, 21), _mux(_bit(a, 29), _bit(b, 12), _bit(b, 28)),
		_bit(b, 6), _bit(a, 11),
		_mux(_bit(b, 1), _bit(a, 25), _bit(a, 4)), _bit(a, 16)
	);
	
	/* S-box 5 works on the results of the previous clock */
	s5_out = _lookup(SBOX_5_OUT,
		g->fb_b, _bit(q, 3), _bit(q, 2), _bit(q, 1), _bit(q, 0), g->fb_a
	);
	
	s5_fb = _lookup(SBOX_5_FB,
		g->fb_b, _bit(q, 3), _bit(q, 2), _bit(q, 1), _bit(q, 0), g->fb_a
	);
	
	fb_a = a & 1;
	fb_b = (b & 1) ^ g->sbox5_fb;
	
	g->a = (a >> 1) ^ (fb_a ? _galois(POLY_A) : 0);
	g->b = (b >> 1) ^ (fb_b ? _galois(g->poly_sel ? POLY_B_ALT : POLY_B) : 0);
	
	/* The polynomial select follows the output bit on even clocks */
	if((g->clk & 1) == 0)
	{
		g->poly_sel = g->out;
	}
	
	g->fb_a = fb_a;
	g->fb_b = fb_b;
	g->sbox = s1 | s2 << 1 | s3 << 2 | s4 << 3;
	g->sbox5_fb = s5_fb;
	g->out = s5_out;
}

/* Next state of the 14-bit run counter */
static uint16_t _run_counter_next(uint16_t v)
{
	uint8_t b12 = _bit(v, 12);
	uint16_t n;
	
	n  = (1 ^ b12);
	n |= (1 ^ b12 ^ _bit(v, 0)) << 1;
	n |= ((v >> 1) & 0x0F) << 2;
	n |= (1 ^ b12 ^ _bit(v, 5)) << 6;
	n |= _bit(v, 6) << 7;
	n |= (1 ^ _bit(v, 7)) << 8;
	n |= _bit(v, 10) << 9;
	n |= (1 ^ b12 ^ _bit(v, 13)) << 10;
	n |= _bit(v, 9) << 11;
	n |= _bit(v, 11) << 12;
	n |= _bit(v, 8) << 13;
	
	return(n);
}

/* Advance the cipher block by one clock. The cipher is frozen while an
 * output byte is waiting to be read */
static void _asic_clock(eurocypher_asic_t *g)
{
	int tick = (g->divider == 0);
	
	if(++g->divider == RUN_TICK)
	{
		g->divider = 0;
	}
	
	/* A run starts on the next tick of the divider */
	if(g->run_pending && tick)
	{
		g->run_pending = 0;
		g->running = 1;
		g->busy = 1;
		g->clk = 0;
	}
	
	if(!g->busy)
	{
		return;
	}
	
	if(g->running && g->clk % RUN_TICK == 0)
	{
		g->counter = _run_counter_next(g->counter);
		
		if(g->counter == RUN_END)
		{
			g->running = 0;
		}
	}
	
	if(g->clk % CLOCKS_PER_BIT == CLOCKS_PER_BIT - 1)
	{
		g->shift = (g->shift << 1) | g->out;
	}
	
	_cipher_clock(g);
	g->clk++;
	
	/* A run ends on the byte boundary after the counter expires */
	if(g->clk % (8 * CLOCKS_PER_BIT) == 0 && !g->running)
	{
		g->busy = 0;
	}
}

/* Load the two shift registers and reset the rest of the cipher */
static void _asic_load(eurocypher_asic_t *g, const uint8_t data[8])
{
	g->a = data[0] | data[1] << 8 | data[2] << 16 | (uint32_t) data[3] << 24;
	g->b = data[4] | data[5] << 8 | data[6] << 16 | (uint32_t) data[7] << 24;
	g->sbox = g->fb_a = g->fb_b = g->sbox5_fb = g->poly_sel = g->out = 0;
}

/* Start a run with the run counter loaded with mode */
static void _asic_start_run(eurocypher_asic_t *g, uint8_t mode)
{
	int i;
	
	g->counter = mode;
	
	if(g->counter != RUN_END)
	{
		g->run_pending = 1;
	}
	
	for(i = 0; i < RUN_TICK; i++)
	{
		_asic_clock(g);
	}
}

/* Clock the block until a byte is ready, or for at most budget clocks.
 * A budget of 0 means no limit. Returns 1 if a byte is ready */
static int _asic_wait(eurocypher_asic_t *g, uint32_t budget)
{
	if(budget == 0)
	{
		while(g->busy) _asic_clock(g);
		
		return(1);
	}
	
	while(g->busy && budget--) _asic_clock(g);
	
	return(!g->busy);
}

/* Read the next output byte. The read starts the following byte */
static uint8_t _asic_read_byte(eurocypher_asic_t *g)
{
	uint8_t v;
	
	_asic_wait(g, 0);
	
	v = g->shift;
	
	g->busy = 1;
	g->clk = 0;
	
	return(v);
}

/* Exchange two bits of a 32-bit field held as four bytes */
static void _swp(uint8_t f[4], uint8_t a, uint8_t b)
{
	uint8_t x = ((f[a >> 3] >> (a & 7)) ^ (f[b >> 3] >> (b & 7))) & 1;
	
	f[a >> 3] ^= x << (a & 7);
	f[b >> 3] ^= x << (b & 7);
}

/* Shuffle a 32-bit field. Each round swaps a fixed bit with one chosen
 * by the next cipher output byte */
static void _shuffle(eurocypher_asic_t *g, uint8_t f[4])
{
	int i;
	
	for(i = 0; i < 32; i++)
	{
		uint8_t k = _asic_read_byte(g) & 0x1F;
		
		_swp(f, _shuffle_bit[i], _shuffle_bit[k]);
	}
}

/* Begin deriving the control word for an interval */
static void _job_start(eurocypher_job_t *j, const uint8_t seed[4], uint32_t cafcnt)
{
	uint8_t data[8];
	
	/* Copy the seed first, it may point into the job being reset */
	memcpy(data, seed, 4);
	data[4] = (cafcnt >>  0) & 0xFF;
	data[5] = (cafcnt >>  8) & 0xFF;
	data[6] = (cafcnt >> 16) & 0x0F;
	data[7] = 0x00;
	
	memset(j, 0, sizeof(eurocypher_job_t));
	memcpy(j->seed, data, 4);
	j->cafcnt = cafcnt;
	
	/* First run: the seed and the frame count */
	_asic_load(&j->asic, data);
	_asic_start_run(&j->asic, FIRST_RUN_MODE);
	
	j->phase = JOB_FIRST_RUN;
}

/* Continue a derivation for at most budget cipher clocks, or to the end if
 * budget is 0. Returns 1 when the control word is ready */
static int _job_step(eurocypher_job_t *j, uint32_t budget)
{
	eurocypher_asic_t *g = &j->asic;
	int i;
	
	if(j->phase == JOB_FIRST_RUN)
	{
		if(!_asic_wait(g, budget))
		{
			return(0);
		}
		
		/* Mask and shuffle the output of the first run */
		for(i = 0; i < 8; i++)
		{
			j->block[i] = _asic_read_byte(g) ^ _free_access_mask[i];
		}
		
		_shuffle(g, &j->block[0]);
		_shuffle(g, &j->block[4]);
		
		/* Second run: the shuffled block */
		_asic_wait(g, 0);
		_asic_load(g, j->block);
		_asic_start_run(g, _lut[j->seed[0] & 0x7F]);
		
		j->phase = JOB_SECOND_RUN;
	}
	
	if(j->phase == JOB_SECOND_RUN)
	{
		if(!_asic_wait(g, budget))
		{
			return(0);
		}
		
		/* The output is the next interval's seed, then the control word */
		for(i = 0; i < 4; i++)
		{
			j->chain[i] = _asic_read_byte(g);
		}
		
		for(i = 0; i < 8; i++)
		{
			j->cw[i] = _asic_read_byte(g);
		}
		
		j->cw[7] &= 0x0F;
		
		j->phase = JOB_DONE;
	}
	
	return(j->phase == JOB_DONE);
}

/* Pack a control word for the MAC PRBS. The 60 bits are sent LSByte first
 * with the bits of each byte reversed */
static uint64_t _cw_to_iw(const uint8_t cw[8])
{
	uint64_t iw = 0;
	int i;
	
	for(i = 0; i < 7; i++)
	{
		iw |= (uint64_t) _rev(cw[i]) << (i * 8);
	}
	
	/* The last byte holds only four bits */
	iw |= (uint64_t) (_rev(cw[7] & 0x0F) >> 4) << 56;
	
	return(iw);
}

/* CRC-16/KERMIT */
static uint16_t _crc16(const uint8_t *data, int len)
{
	uint16_t crc = 0x0000;
	int i, b;
	
	for(i = 0; i < len; i++)
	{
		crc ^= data[i];
		
		for(b = 0; b < 8; b++)
		{
			crc = (crc & 1) ? (crc >> 1) ^ 0x8408 : crc >> 1;
		}
	}
	
	return(crc);
}

/* Send the ECM for the current interval */
static void _send_ecm(vid_t *s)
{
	eurocypher_t *e = &s->mac.ei;
	uint8_t *pkt = e->ecm_pkt;
	uint16_t crc;
	
	memset(pkt, 0, MAC_PAYLOAD_BYTES);
	
	pkt[0] = 0x3F;                                       /* Broadcast message */
	pkt[1] = 0x0B;                                       /* Length, including this byte */
	pkt[2] = 0x40;                                       /* Message type */
	pkt[3] = (e->cafcnt >>  0) & 0xFF;                   /* CAFCNT */
	pkt[4] = (e->cafcnt >>  8) & 0xFF;
	pkt[5] = ((e->cafcnt >> 16) & 0x0F) | ECM_FLAGS;
	memcpy(&pkt[6], e->seed, 4);                         /* Seed */
	
	crc = _crc16(&pkt[1], 9);
	pkt[10] = (crc >> 0) & 0xFF;
	pkt[11] = (crc >> 8) & 0xFF;
	
	mac_golay_encode(pkt + 1, 30);
	mac_write_packet(s, 0, EUROCYPHER_ECM_ADDR, 0, pkt, 0);
}

static void _add_crc(uint8_t *msg, int len)
{
	uint16_t crc = _crc16(msg, len);
	
	msg[len + 0] = (crc >> 0) & 0xFF;
	msg[len + 1] = (crc >> 8) & 0xFF;
}

/* -=- Now and next programme -=- */

#define PT_BROADCAST 0x3F
#define PT_CATEGORY  0xC7

#define PACKET_DATA 45
#define CATEGORY 0xEC
#define MSG_PROGRAMME_NAME 0x04
#define MSG_LOCALE 0xFC
#define NAME_FLAGS 0x1F
#define NAME_ATTRIBUTE 0b10110000
#define INFO_LENGTH 44
#define INFO_END_FLAGS ECM_FLAGS
#define INFO_MODE 0x01
#define RATING 1
#define LOCALE_FLAGS 0x25
#define PROGRAMME_INTERVALS 703
#define NOW_NEXT_PERIOD (4 * EUROCYPHER_ECM_INTERVAL)
#define LOCALE_PERIOD 128

static const char *_programme_name = "     BSB PROGRAMMING\x90     by hacktv\x94 \x94 ";

static const char *_rating_names =
	"U   " "PG  " "PG12" "15  " "18  " "    " "    ";

static const char *_currency = "#  ";

static void _finish_packet(uint8_t pkt[MAC_PAYLOAD_BYTES], uint8_t *msg)
{
	_add_crc(msg, msg[0] - 2);
	mac_golay_encode(pkt + 1, 30);
}

static void _programme_name_packet(uint8_t pkt[MAC_PAYLOAD_BYTES], int programme, const char *name)
{
	uint8_t *msg = &pkt[1];
	size_t len = strlen(name);
	
	if(len > PACKET_DATA - 10)
	{
		len = PACKET_DATA - 10;
	}
	
	memset(pkt, 0, MAC_PAYLOAD_BYTES);
	
	pkt[0] = PT_BROADCAST;
	msg[0] = 8 + len + 2;                                /* Length, including this byte and the CRC */
	msg[1] = MSG_PROGRAMME_NAME | (programme & 3);       /* Message type and programme number */
	msg[2] = 0xFF;
	msg[6] = NAME_FLAGS;
	msg[7] = NAME_ATTRIBUTE;
	memcpy(&msg[8], name, len);
	
	_finish_packet(pkt, msg);
}

static void _programme_info_packet(uint8_t pkt[MAC_PAYLOAD_BYTES], int programme, uint32_t end, uint32_t cafcnt)
{
	uint8_t *msg = &pkt[2];
	uint32_t window = PROGRAMME_INTERVALS;
	
	memset(pkt, 0, MAC_PAYLOAD_BYTES);
	
	pkt[0] = PT_CATEGORY;
	pkt[1] = CATEGORY;
	msg[0] = INFO_LENGTH;                                /* Length, including this byte and the CRC */
	msg[1] = programme & 3;                              /* Programme number */
	msg[3] = (window >>  0) & 0xFF;                      /* Programme length in intervals */
	msg[4] = (window >>  8) & 0xFF;
	msg[5] = (window >> 16) & 0x0F;
	msg[6] = (end >>  0) & 0xFF;                         /* Interval the programme ends in */
	msg[7] = (end >>  8) & 0xFF;
	msg[8] = ((end >> 16) & 0x0F) | ((cafcnt & 1) << 4) | INFO_END_FLAGS;
	msg[28] = INFO_MODE;
	msg[29] = RATING << 4;
	
	_finish_packet(pkt, msg);
}

static void _locale_packet(uint8_t pkt[MAC_PAYLOAD_BYTES])
{
	uint8_t *msg = &pkt[1];
	
	memset(pkt, 0, MAC_PAYLOAD_BYTES);
	
	pkt[0] = PT_BROADCAST;
	msg[0] = 44;                                         /* Length, including this byte and the CRC */
	msg[1] = MSG_LOCALE;                                 /* Message type */
	memset(&msg[2], 0xFF, 8);                            /* Location bitmap */
	msg[10] = LOCALE_FLAGS;
	memcpy(&msg[11], _currency, 3);
	memcpy(&msg[14], _rating_names, 28);
	
	_finish_packet(pkt, msg);
}

static void _send_now_next(vid_t *s, int frame)
{
	uint8_t pkt[MAC_PAYLOAD_BYTES];
	uint8_t fcnt = frame & 0xFF;
	uint32_t cafcnt = ((uint32_t) frame >> 8) & 0xFFFFF;
	uint32_t programme = (cafcnt + 1) / PROGRAMME_INTERVALS;
	uint32_t end;
	int info;
	
	if(fcnt % LOCALE_PERIOD == 64)
	{
		_locale_packet(pkt);
		mac_write_packet(s, 0, EUROCYPHER_EMM_ADDR, 0, pkt, 0);
	}
	
	/* The programme info must go out in the frame before an ECM */
	switch(fcnt % NOW_NEXT_PERIOD)
	{
	case 1 * EUROCYPHER_ECM_INTERVAL - 2: info = 0; break;
	case 1 * EUROCYPHER_ECM_INTERVAL - 0: info = 1; break;
	case 3 * EUROCYPHER_ECM_INTERVAL - 2: info = 0; programme++; break;
	case 3 * EUROCYPHER_ECM_INTERVAL - 0: info = 1; programme++; break;
	default: return;
	}
	
	if(info)
	{
		end = ((programme + 1) * PROGRAMME_INTERVALS - 1) & 0xFFFFF;
		_programme_info_packet(pkt, programme, end, cafcnt);
	}
	else
	{
		_programme_name_packet(pkt, programme, _programme_name);
	}
	
	mac_write_packet(s, 0, EUROCYPHER_ECM_ADDR, 0, pkt, 0);
}

static void _show_ecm(eurocypher_t *e)
{
	int i;
	
	if(!e->shown)
	{
		fprintf(stderr, "\n+--------+-------------+-------------------------+-------------------------+-------------+");
		fprintf(stderr, "\n| CAFCNT |  ECM  seed  |       Control word      |    IM bus byte order    | Chained key |");
		e->shown = 1;
	}
	
	fprintf(stderr, "\n+--------+-------------+-------------------------+-------------------------+-------------+");
	fprintf(stderr, "\n| %05X  | ", e->cafcnt);
	for(i = 0; i < 4; i++) fprintf(stderr, "%02X ", e->seed[i]);
	fprintf(stderr, "| ");
	for(i = 0; i < 8; i++) fprintf(stderr, "%02X ", e->cw[i]);
	fprintf(stderr, "| ");
	for(i = 0; i < 8; i++) fprintf(stderr, "%02X ", (uint8_t) ((e->iw >> (i * 8)) & 0xFF));
	fprintf(stderr, "| ");
	for(i = 0; i < 4; i++) fprintf(stderr, "%02X ", e->chain[i]);
	fprintf(stderr, "|");
}

/* Switch to the control word for a new interval and begin the next one */
static void _begin_interval(vid_t *s, uint32_t cafcnt)
{
	eurocypher_t *e = &s->mac.ei;
	uint8_t seed[4];
	int i;
	
	if(e->job.phase == JOB_IDLE || e->job.cafcnt != cafcnt)
	{
		/* Nothing was prepared for this interval, start with a random seed */
		for(i = 0; i < 4; i++)
		{
			seed[i] = rand() & 0xFF;
		}
		
		_job_start(&e->job, seed, cafcnt);
	}
	
	_job_step(&e->job, 0);
	
	e->last_iw = e->iw;
	
	e->cafcnt = cafcnt;
	memcpy(e->seed, e->job.seed, 4);
	memcpy(e->cw, e->job.cw, 8);
	memcpy(e->chain, e->job.chain, 4);
	e->iw = _cw_to_iw(e->cw);
	
	/* The receiver seeds the next interval from this one, so do the same */
	_job_start(&e->job, e->chain, (cafcnt + 1) & 0xFFFFF);
	
	if(s->conf.showecm)
	{
		_show_ecm(e);
	}
}

int eurocypher_init(vid_t *s, const char *mode)
{
	eurocypher_t *e = &s->mac.ei;
	
	if(strcmp(mode, "conditional") == 0)
	{
		fprintf(stderr, "Eurocypher conditional mode is not supported yet.\n");
		return(VID_ERROR);
	}
	else if(strcmp(mode, "free") != 0)
	{
		fprintf(stderr, "Unrecognised Eurocypher mode.\n");
		return(VID_ERROR);
	}
	
	memset(e, 0, sizeof(eurocypher_t));
	
	_begin_interval(s, 0);
	e->last_iw = e->iw;
	
	return(VID_OK);
}

void eurocypher_next_frame(vid_t *s, int frame)
{
	eurocypher_t *e = &s->mac.ei;
	uint32_t cafcnt = ((uint32_t) frame >> 8) & 0xFFFFF;
	uint8_t fcnt = frame & 0xFF;
	
	if(cafcnt != e->cafcnt)
	{
		_begin_interval(s, cafcnt);
	}
	else
	{
		/* Do a little of the next interval's derivation */
		_job_step(&e->job, EUROCYPHER_CLOCKS_PER_FRAME);
	}
	
	/* A new control word takes effect one frame after CAFCNT changes */
	s->mac.cw = (fcnt == 0 ? e->last_iw : e->iw);
	
	if((fcnt % EUROCYPHER_ECM_INTERVAL) == 1)
	{
		_send_ecm(s);
	}
	
	_send_now_next(s, frame);
}

