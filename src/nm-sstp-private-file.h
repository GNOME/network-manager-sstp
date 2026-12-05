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
 */

#ifndef NM_SSTP_PRIVATE_FILE_H
#define NM_SSTP_PRIVATE_FILE_H

/*
 * Access to the certificate and key files of private connections, i.e.
 * connections with a "user" in connection.permissions (CVE-2025-9615).
 *
 * The service, sstpc and pppd run as root. For a private connection a file is
 * read on behalf of the owner and copied to /run/NetworkManager/cert/, owned
 * by root with mode 600, so a user can't make the service use files that only
 * other users can read.
 *
 * This needs nm_utils_copy_cert_as_user() from libnm 1.52.2, 1.54.3 or 1.56
 * and later. configure picks the implementation:
 *   nm-sstp-private-file.c         reads the files as the owner
 *   nm-sstp-private-file-compat.c  older libnm: the files are used as they
 *                                  are, read by root, like before
 */

/* Get the file to hand to sstpc or pppd for @filename. For a private
 * connection (@user is not NULL) this is a copy read as @user, which is
 * removed by nm_sstp_private_file_cleanup(). Otherwise it is @filename.
 *
 * Returns the path (to be freed by the caller), or NULL with @error set. */
char *nm_sstp_private_file_get (const char *filename,
                                const char *user,
                                GError **error);

/* nm_utils_file_is_private_key(), with the file read as @user for a
 * private connection. */
gboolean nm_sstp_private_file_is_private_key (const char *filename,
                                              const char *user,
                                              gboolean *out_encrypted);

/* Remove the copies made by nm_sstp_private_file_get() */
void nm_sstp_private_file_cleanup (void);

/* TRUE if private files are read as their owner, i.e. the service can
 * declare supports-safe-private-file-access */
gboolean nm_sstp_private_file_is_supported (void);

#endif /* NM_SSTP_PRIVATE_FILE_H */
