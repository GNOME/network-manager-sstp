/* -*- Mode: C; tab-width: 4; indent-tabs-mode: s; c-basic-offset: 4 -*- */
/* SPDX-License-Identifier: GPL-2.0-or-later */
/* nm-sstp-service - SSTP VPN integration with NetworkManager
 */

/*
 * Fallback for libnm without nm_utils_copy_cert_as_user(), built when
 * configure doesn't enable safe private file access. Files are used as
 * they are, and read by root, also for private connections. The .name file
 * then doesn't declare supports-safe-private-file-access, so NetworkManager
 * versions that enforce it won't activate private connections.
 */

#include "nm-default.h"

#include "nm-sstp-private-file.h"

char *
nm_sstp_private_file_get (const char *filename, const char *user, GError **error)
{
    g_return_val_if_fail (filename, NULL);

    return g_strdup (filename);
}

gboolean
nm_sstp_private_file_is_private_key (const char *filename,
                                     const char *user,
                                     gboolean *out_encrypted)
{
    return nm_utils_file_is_private_key (filename, out_encrypted);
}

void
nm_sstp_private_file_cleanup (void)
{
}

gboolean
nm_sstp_private_file_is_supported (void)
{
    return FALSE;
}
