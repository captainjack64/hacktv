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

#ifndef _EUROCYPHER_H
#define _EUROCYPHER_H

#include <stdint.h>

/* MAC packet address the ECMs are sent on */
#define EUROCYPHER_ECM_ADDR 640

/* MAC packet address the EMMs are sent on */
#define EUROCYPHER_EMM_ADDR 1

/* Frames between ECM repeats, about half a second */
#define EUROCYPHER_ECM_INTERVAL 12

/* Cipher clocks of control word derivation done per frame */
#define EUROCYPHER_CLOCKS_PER_FRAME 20000

/* State of the cipher block */
typedef struct {
	
	uint32_t a, b;          /* Shift registers A and B */
	uint8_t  sbox;          /* Registered outputs of S-boxes 1 to 4 */
	uint8_t  fb_a, fb_b;    /* Registered feedback bits of A and B */
	uint8_t  sbox5_fb;      /* S-box 5 feedback into register B */
	uint8_t  poly_sel;      /* Selects register B's polynomial */
	uint8_t  out;           /* Output bit */
	
	uint8_t  shift;         /* Output byte being assembled */
	int      busy;          /* Output byte is not ready yet */
	uint32_t clk;           /* Cipher clocks since the last start */
	
	uint16_t divider;       /* Free running clock divider */
	int      run_pending;   /* A run is waiting for the divider */
	int      running;
	uint16_t counter;       /* 14-bit run counter */
	
} eurocypher_asic_t;

/* A control word derivation, resumable between frames */
typedef struct {
	
	eurocypher_asic_t asic;
	int      phase;
	uint32_t cafcnt;        /* Interval the control word is for */
	uint8_t  seed[4];
	uint8_t  block[8];      /* Intermediate block between the two runs */
	uint8_t  cw[8];
	uint8_t  chain[4];      /* Seed of the following interval */
	
} eurocypher_job_t;

typedef struct {
	
	int      shown;         /* --showecm header has been printed */
	
	uint32_t cafcnt;        /* Interval on air */
	uint8_t  seed[4];       /* ECM seed for it */
	uint8_t  cw[8];         /* Control word derived from the seed */
	uint8_t  chain[4];      /* Seed of the next interval */
	uint64_t iw;            /* Control word packed for the PRBS */
	uint64_t last_iw;       /* The previous interval's */
	
	eurocypher_job_t job;   /* Next interval's derivation */
	
	uint8_t  ecm_pkt[MAC_PAYLOAD_BYTES];
	
} eurocypher_t;

extern int eurocypher_init(vid_t *s, const char *mode);
extern void eurocypher_next_frame(vid_t *s, int frame);

#endif

