/* hacktv - Analogue video transmitter for the HackRF                    */
/*=======================================================================*/
/* Copyright 2017 Philip Heron <phil@sanslogic.co.uk>                    */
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
#ifndef _HACKTV_H
#define _HACKTV_H

#include <stdint.h>
#include "video.h"
#include "rf.h"

/* Return codes */
#define HACKTV_OK             0
#define HACKTV_ERROR         -1
#define HACKTV_OUT_OF_MEMORY -2

/* Standard audio sample rate */
#define HACKTV_AUDIO_SAMPLE_RATE 32000

/* Program state */
typedef struct {
	
	/* Configuration */
	char *output_type;
	char *output;
	char *mode;
	int samplerate;
	int pixelrate;
	float level;
	float deviation;
	float gamma;
	int interlace;
	av_fit_mode_t fit_mode;
	r64_t min_aspect;
	r64_t max_aspect;
	int repeat;
	int shuffle;
	int verbose;
	char *d11;
	char *systercnr;
	char *teletext;
	char *logo;
	char *wss;
	int letterbox;
	int pillarbox;
	char *videocrypt;
	char *videocrypt2;
	char *videocrypts;
	int findkey;
	int showserial;
	char *syster;
	int systeraudio;
	int d14;
	int cablecrypt;
	int cablecrypt_emm;
	uint32_t cablecrypt_serial;
	int luxcrypt;
	char *eurocrypt;
	char *eurocypher;
	int acp;
	int vits;
	int vitc;
	int cc608;
	int filter;
	int subtitles;
	int txsubtitles;
	int nocolour;
	int s_video;
	int noaudio;
	int nonicam;
	int a2stereo;
	int scramble_video;
	int scramble_audio;
	uint64_t frequency;
	int amp;
	int gain;
	char *antenna;
	int file_type;
	int timestamp;
	int position;
	uint32_t enableemm;
	uint32_t disableemm;
	int showecm;
	int chid;
	int mac_audio_stereo;
	int mac_audio_quality;
	int mac_audio_protection;
	int mac_audio_companded;
	char *sis;
	int swap_iq;
	int64_t offset;
	char *passthru;
	float volume;
	int downmix;
	int fmaudiotest;
	int ec_mat_rating;
	char *ec_ppv;
	int nodate;
	int invert_video;
	char *raw_bb_file;
	int16_t raw_bb_blanking_level;
	int16_t raw_bb_white_level;
	char *cps;
	int secam_field_id;
	int secam_field_id_lines;
	int list_modes;
	int json;
	char *ffmt;
	char *fopts;
	int fl2k_audio;
	
	/* Video encoder state */
	vid_t vid;
	
	/* RF sink interface */
	rf_t rf;
	
} hacktv_t;

#endif

