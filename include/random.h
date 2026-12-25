/*
 * ProFTPD - FTP server daemon
 * Copyright (c) 2017-2026 The ProFTPD Project team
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
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 *
 * As a special exemption, TJ Saunders and other respective copyright holders
 * give permission to link this program with OpenSSL, and distribute the
 * resulting executable, without including the source code for OpenSSL in the
 * source distribution.
 */

#ifndef PR_RANDOM_H
#define PR_RANDOM_H

/* Initialize the random number generator. */
int pr_random_init(void);

/* Fill the given buffer with cryptographically secure random bytes.  Returns
 * zero on success, or -1 if there was an error, with errno set appropriately.
 * Without OpenSSL support, this reads from /dev/urandom, and thus may fail
 * e.g. in a chroot; callers MUST check the return value.
 */
int pr_random_bytes(unsigned char *buf, size_t len);

/* Return the next random number between the given min/max numbers, inclusive.
 * This uses pr_random_bytes(), but silently falls back to random(3)/rand(3) if
 * that fails; use pr_random_bytes() where unpredictable values are required.
 */
long pr_random_next(long min, long max);

#endif /* PR_RANDOM_H */
