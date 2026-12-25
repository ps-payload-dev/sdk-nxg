/* Copyright (C) 2024 John Törnblom
   Copyright (C) 2025 John Törnblom
   Copyright (C) 2026 ItsJokerZz

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include "mdbg.h"
#include "kernel.h"
#include "lock.h"
#include "syscall.h"

#if defined(__ORBIS__)
#include <ps4/authid.h>
#elif defined(__PROSPERO__)
#include <ps5/authid.h>
#endif

/**
 *
 **/
#define MDBG_MEMOP_READ 0x12
#define MDBG_MEMOP_WRITE 0x13

/**
 *
 **/
typedef struct mdbg_cmd {
  unsigned long type;
  unsigned long cmd;
} mdbg_cmd_t;

/**
 *
 **/
typedef struct mdbg_memop_args {
  int pid;
  unsigned long src;
  unsigned long dst;
  unsigned long len;
} mdbg_memop_args_t;

/**
 *
 **/
typedef struct mdbg_res {
  int status;
  unsigned long len;
} mdbg_res_t;

static int priv_lock = 0;
static int priv_users = 0;
static unsigned long priv_authid = 0;
static unsigned char priv_caps[16];

static int mdbg_priv_raise(int pid) {
  static const unsigned char privcaps[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                             0xff, 0xff, 0xff, 0xff};

  if (kernel_get_ucred_caps(pid, priv_caps)) {
    return -1;
  }

  if (!(priv_authid = kernel_get_ucred_authid(pid))) {
    return -1;
  }

  if (kernel_set_ucred_authid(pid, SCE_AUTHID_COREDUMP)) {
    return -1;
  }

  if (kernel_set_ucred_caps(pid, privcaps)) {
    kernel_set_ucred_authid(pid, priv_authid);
    return -1;
  }

  return 0;
}

static int mdbg_priv_restore(int pid) {
  int ret = kernel_set_ucred_authid(pid, priv_authid);

  if (kernel_set_ucred_caps(pid, priv_caps)) {
    ret = -1;
  }

  return ret;
}

/**
 * The credentials belong to the whole process, so the first thread in raises
 * them and the last one out restores them. The lock is not held while copying.
 * The syscall succeeds even if the kernel refused the memory; res.status tells.
 **/
static int mdbg_memop(int memop, mdbg_memop_args_t *args) {
  int pid = (int)ps_syscall(SYS_getpid);
  mdbg_cmd_t cmd = {1, memop};
  mdbg_res_t res;
  int restore = 0;
  long err;

  if (args->pid < 0) {
    args->pid = pid;
  }

  crt_lock(&priv_lock);
  if (!priv_users && mdbg_priv_raise(pid)) {
    crt_unlock(&priv_lock);
    return -1;
  }
  priv_users++;
  crt_unlock(&priv_lock);

  do {
    res.len = res.status = 0;
    if ((err = ps_syscall(SYS_mdbg_call, &cmd, args, &res)) < 0) {
      break;
    }
    args->src += res.len;
    args->dst += res.len;
    args->len -= res.len;
  } while (res.status != 0 && args->len && res.len);

  if (err >= 0 && res.status != 0 && args->len) {
    err = -1;
  }

  crt_lock(&priv_lock);
  if (!--priv_users) {
    restore = mdbg_priv_restore(pid);
  }
  crt_unlock(&priv_lock);

  if (restore) {
    return -1;
  }

  return err;
}

int mdbg_copyout(int pid, unsigned long addr, void *buf, unsigned long len) {
  mdbg_memop_args_t args = {pid, addr, (unsigned long)buf, len};

  return mdbg_memop(MDBG_MEMOP_READ, &args);
}

int mdbg_copyin(int pid, const void *buf, unsigned long addr,
                unsigned long len) {
  mdbg_memop_args_t args = {pid, addr, (unsigned long)buf, len};

  return mdbg_memop(MDBG_MEMOP_WRITE, &args);
}

int mdbg_setchar(int pid, unsigned long addr, char val) {
  return mdbg_copyin(pid, &val, addr, sizeof(val));
}

int mdbg_setshort(int pid, unsigned long addr, short val) {
  return mdbg_copyin(pid, &val, addr, sizeof(val));
}

int mdbg_setint(int pid, unsigned long addr, int val) {
  return mdbg_copyin(pid, &val, addr, sizeof(val));
}

int mdbg_setlong(int pid, unsigned long addr, long val) {
  return mdbg_copyin(pid, &val, addr, sizeof(val));
}

long mdbg_getlong(int pid, unsigned long addr) {
  long val = 0;

  mdbg_copyout(pid, addr, &val, sizeof(val));

  return val;
}

int mdbg_getint(int pid, unsigned long addr) {
  int val = 0;

  mdbg_copyout(pid, addr, &val, sizeof(val));

  return val;
}

short mdbg_getshort(int pid, unsigned long addr) {
  short val = 0;

  mdbg_copyout(pid, addr, &val, sizeof(val));

  return val;
}

char mdbg_getchar(int pid, unsigned long addr) {
  char val = 0;

  mdbg_copyout(pid, addr, &val, sizeof(val));

  return val;
}
