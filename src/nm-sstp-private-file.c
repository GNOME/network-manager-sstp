/* -*- Mode: C; tab-width: 4; indent-tabs-mode: s; c-basic-offset: 4 -*- */
/* nm-sstp-service - SSTP VPN integration with NetworkManager
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * Based on the fix for CVE-2025-9615 in NetworkManager-openvpn.
 */

/* nm_utils_copy_cert_as_user() was backported to libnm 1.52.2 and 1.54.3,
 * which NM_VERSION_MAX_ALLOWED can't express; configure checked that it
 * exists before building this file. */
#undef NM_VERSION_MAX_ALLOWED

#include "nm-default.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include "nm-sstp-private-file.h"

/* The copies made for the current connection */
static GPtrArray *tmp_files;

/*
 * nm_utils_copy_cert_as_user(), keeping the extension of @filename.
 *
 * The copy gets a random name without an extension, but libnm only accepts a
 * private key if the file name ends in .der, .pem, .p12 or .key (see
 * nm_utils_file_is_private_key()). Rename the copy in place to carry the
 * same extension as the original.
 */
static char *
copy_file_as_user (const char *filename, const char *user, GError **error)
{
    gs_free char *copy = NULL;
    const char *base = strrchr (filename, '/');
    const char *ext;
    char *renamed;

    copy = nm_utils_copy_cert_as_user (filename, user, error);
    if (!copy)
        return NULL;

    ext = strrchr (base ? base + 1 : filename, '.');
    if (!ext || !ext[1] || strlen (ext) > 8)
        return g_steal_pointer (&copy);
    for (const char *c = ext + 1; *c; c++) {
        if (!g_ascii_isalnum (*c))
            return g_steal_pointer (&copy);
    }

    renamed = g_strconcat (copy, ext, NULL);
    if (rename (copy, renamed) != 0) {
        int errsv = errno;

        unlink (copy);
        g_free (renamed);
        g_set_error (error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_LAUNCH_FAILED,
                     _("Failed to rename the copy of '%s': %s"),
                     filename, g_strerror (errsv));
        return NULL;
    }
    return renamed;
}

char *
nm_sstp_private_file_get (const char *filename, const char *user, GError **error)
{
    char *copy;

    g_return_val_if_fail (filename, NULL);

    if (!user)
        return g_strdup (filename);

    copy = copy_file_as_user (filename, user, error);
    if (copy) {
        if (!tmp_files)
            tmp_files = g_ptr_array_new_with_free_func (g_free);
        g_ptr_array_add (tmp_files, g_strdup (copy));
    }
    return copy;
}

gboolean
nm_sstp_private_file_is_private_key (const char *filename,
                                     const char *user,
                                     gboolean *out_encrypted)
{
    gs_free char *copy = NULL;
    gboolean ret;

    *out_encrypted = FALSE;
    if (!user)
        return nm_utils_file_is_private_key (filename, out_encrypted);

    copy = copy_file_as_user (filename, user, NULL);
    if (!copy)
        return FALSE;

    ret = nm_utils_file_is_private_key (copy, out_encrypted);
    unlink (copy);
    return ret;
}

void
nm_sstp_private_file_cleanup (void)
{
    if (!tmp_files)
        return;

    for (guint i = 0; i < tmp_files->len; i++)
        unlink ((const char *) tmp_files->pdata[i]);
    g_clear_pointer (&tmp_files, g_ptr_array_unref);
}

gboolean
nm_sstp_private_file_is_supported (void)
{
    return TRUE;
}
