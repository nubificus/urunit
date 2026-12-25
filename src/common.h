// Copyright (c) 2023-2026, Nubificus LTD
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef COMMON_H 
#define COMMON_H 

#include <ctype.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#define SERIAL_MAX_SZ 10

#ifdef DEBUG
#define SHOW_DEBUG 1
#else
#define SHOW_DEBUG 0
#endif

#define DEBUG_PRINTF(fmt, ...) \
	do { if (SHOW_DEBUG) fprintf(stderr, "[DEBUG] " fmt, __VA_ARGS__); } while (0)

#define DEBUG_PRINT(fmt) \
	do { if (SHOW_DEBUG) fprintf(stderr, "[DEBUG] " fmt); } while (0)

struct block_config {
	char *id;
	char *mountpoint;
};

struct net_config {
	char *ip;
	char *gateway;
	char *mask;
};

struct event_fds {
	int sfd;
	int btn_fd;
};

enum guest_event {
	EVENT_NONE,	// Nothing that matters happened.
	EVENT_CHILD,	// A child exited.
	EVENT_SHUTDOWN,	// The guest was asked to shut down.
	EVENT_TIMEOUT,	// The timeout expired.
	EVENT_ERROR,	// Events can not be received any more.
};

int ensure_dir(const char *path);
int mkdir_all(const char *path, mode_t mode, char *first_dir);
int rm_empty_dirs(const char *dir, const char *top_dir);
char *skip_n_words(const char *str, size_t n);
int is_block_fs(const char *fs_type);
int is_network_fs(const char *fs_type);
int is_cloud_storage_fs(const char *fs_type);
int fill_parent_sigset(sigset_t *set);
int wait_for_app(struct event_fds *fds, pid_t app_pid);

// Platform specific functions
int setup_console(void);
int remount_root_rw(void);
char *get_boot_var(const char *name);
char *read_raw_device(int fd, size_t *size);
int configure_network(struct net_config *net);
int read_block_dev_serial(const char *device_name, char *serial, const size_t size);
int find_vblock_device_by_order(const uint32_t n, char *device_path);
int find_vblock_device_by_serial(const char *target_serial, char *device_path);
int mount_special_fs(void);
int mount_block_vols(struct block_config **vols);
int set_default_route(void);
void unmount_external(void);
int set_subreaper(void);
void request_reboot(void);
int open_power_button(void);
int setup_signalfd(int *sfd);
int disable_cad(void);
enum guest_event wait_for_event(struct event_fds *fds, int timeout_ms);

#endif // COMMON_H
