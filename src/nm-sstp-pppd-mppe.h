/* -*- Mode: C; tab-width: 4; indent-tabs-mode: t; c-basic-offset: 4 -*- */
/* SPDX-License-Identifier: GPL-2.0-or-later */
/* nm-sstp-service - sstp (and other pppd) integration with NetworkManager
 *
 * (C) 2007 - 2008 Novell, Inc.
 * (C) 2008 - 2009 Red Hat, Inc.
 */

#ifndef __SSTP_MPPE_H__
#define __SSTP_MPPE_H__


#ifdef HAVE_MPPE_KEYS_FUNCTIONS
#define MPPE 1
#include <pppd/chap_ms.h>
#include <pppd/mppe.h>
#else

/*
 * Get the MPPE recv key
 */
int mppe_get_recv_key(unsigned char *recv_key, int length);

/*
 * Get the MPPE send key
 */
int mppe_get_send_key(unsigned char *send_key, int length);

/*
 * Check if the MPPE keys are set
 */
bool mppe_keys_isset(void);

#endif  // #ifdef HAVE_MPPE_KEYS_FUNCTIONS
#endif  // #ifdef __SSTP_MPPE_H__
