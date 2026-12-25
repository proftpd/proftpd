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

#include "conf.h"

#ifdef PR_USE_OPENSSL
#include <openssl/rand.h>
#endif /* PR_USE_OPENSSL */

/* Note: Make sure that we initialize the state for both random(3) and rand(3),
 * as modules/code may make use of either (or both) of them; see Issue #1396.
 */
int pr_random_init(void) {
#if defined(HAVE_RANDOM)
  struct timeval tv;

  gettimeofday(&tv, NULL);
  srandom(getpid() ^ tv.tv_usec);
#endif /* HAVE_RANDOM */

  srand((unsigned int) (getpid() * time(NULL)));
  return 0;
}

int pr_random_bytes(unsigned char *buf, size_t len) {
#if !defined(PR_USE_OPENSSL)
  int fd, xerrno = 0;
#endif /* Not PR_USE_OPENSSL */

  if (buf == NULL ||
      len == 0 ||
      len > INT_MAX) {
    errno = EINVAL;
    return -1;
  }

#if defined(PR_USE_OPENSSL)
  if (RAND_bytes(buf, (int) len) != 1) {
    errno = EIO;
    return -1;
  }
#else
  /* Use non-blocking IO, so that we do not block/wait; many platforms alias
   * /dev/urandom to /dev/random.
   */
  fd = open("/dev/urandom", O_RDONLY|O_NONBLOCK);
  if (fd < 0) {
    return -1;
  }

  while (len > 0) {
    ssize_t nread;

    nread = read(fd, buf, len);
    if (nread < 0 &&
        errno == EINTR) {
      continue;
    }

    if (nread <= 0) {
      xerrno = nread < 0 ? errno : EIO;
      break;
    }

    buf += nread;
    len -= nread;
  }

  (void) close(fd);

  if (len > 0) {
    errno = xerrno;
    return -1;
  }
#endif /* PR_USE_OPENSSL */

  return 0;
}

long pr_random_next(long min, long max) {
  long r, scaled;

  if (pr_random_bytes((unsigned char *) &r, sizeof(r)) < 0) {
    /* No secure random source available, e.g. we might be in a chroot. */
#if defined(HAVE_RANDOM)
    r = random();
#else
    r = (long) rand();
#endif /* HAVE_RANDOM */
  }

  /* Clear the sign bit, lest the scaled value be less than the minimum. */
  r &= LONG_MAX;

  scaled = (r % (max - min + 1)) + min;
  return scaled;
}
