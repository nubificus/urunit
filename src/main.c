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

// Parts of the following code are taken from
// https://github.com/krallin/tini/tree/master
// which comes with the The MIT License (MIT)
// In particular:
// The MIT License (MIT)
//
// Copyright (c) 2015 Thomas Orozco <thomas@orozco.fr>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.
//
// For more information, please check https://github.com/krallin/tini/blob/master/LICENSE

#include <sys/wait.h>
#include <sys/stat.h>

#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "common.h"

#define STATUS_MAX 255
#define STATUS_MIN 0

// ro_buf: A read-only pointer to read-only characters.
typedef const char *const ro_buf;

struct process_config {
	uint32_t uid;
	uint32_t gid;
	char     *wdir;
	uint32_t argc;
	char     **argv;
	uint32_t no_terminal;
};

// env_list: The environment variables from the configuration. vars ends
// with NULL, or is NULL for an empty list. path points to the PATH entry in
// vars, or is NULL when there is none.
struct env_list {
	char **vars;
	char *path;
};

struct app_exec_config {
	char	 **envs;
	char	 *path_env;
	struct process_config *pr_conf;
	struct block_config **blk_conf;
	struct net_config *net_conf;
};

extern char **environ;

int isolate_child(void) {
	int ret = 0;
	sigset_t set;

	ret = sigemptyset(&set);
	if (ret) {
		perror("sigemptyset");
		return 1;
	}
	ret = sigaddset(&set, SIGTTOU);
	if (ret) {
		perror("sigaddset");
		return 1;
	}
	ret = sigaddset(&set, SIGTTIN);
	if (ret) {
		perror("sigaddset");
		return 1;
	}
	ret = sigprocmask(SIG_BLOCK, &set, NULL);
	if (ret) {
		perror("sigprocmask");
		return 1;
	}

	// Put the child into a new process group.
	if (setpgid(0, 0) < 0) {
		perror("setpgid");
		return 1;
	}

	// If there is a tty, allocate it to this new process group. We
	// can do this in the child process because we're blocking
	// SIGTTIN / SIGTTOU.
	// Doing it in the child process avoids a race condition scenario
	// if urunit is calling urunit (in which case the grandparent may make the
	// parent the foreground process group, and the actual child ends up...
	// in the background!)
	if (tcsetpgrp(STDIN_FILENO, getpgrp())) {
		if (errno != ENOTTY && errno != ENXIO) {
			perror("tcsetpgrp");
			return 1;
		}
	}

	return 0;
}

// read_exact_size: Reads exactly sz bytes from a file. It returns a
// dynamically allocated memory and the caller is responsible to free it.
//
// Arguments:
// 1. f:	The pointer to a FILE
// 2. sz:	The amount of bytes to read
//
// Return value:
// On success it returns a buffer of sz + 1 bytes: the sz bytes read from the
// file followed by a trailing NUL, so callers can treat it as a string (the
// same contract as the raw-device path). The caller frees it.
// On failure, it returns NULL.
char *read_exact_size(FILE *f, size_t sz) {
	size_t total_read = 0;
	size_t bytes_read = 0;
	char *buffer = NULL;

	// Allocate one extra byte for a trailing NUL so the buffer is a valid
	// C string, as read_raw_device already does. The parsers stop at the
	// buffer size and do not need it, so the NUL is defence in depth.
	buffer = malloc(sz + 1);
	if (!buffer) {
		fprintf(stderr, "Failed to allocate memory for file contents\n");
		return NULL;
	}

	while (total_read < sz) {
		bytes_read = fread(buffer + total_read, 1, sz - total_read, f);
		// the retrun value of fread does not distinguish between EOF and
		// an error. Therefore, we have to use feof and ferror.
		if (bytes_read == 0) {
			if (feof(f)) {
				// No more bytes to read.
				break;
			} else if (ferror(f)) {
				fprintf(stderr, "Failed to read file data at offset %zu\n", total_read);
				goto read_exact_error;
			}
		}
		total_read += bytes_read;
	}

	// We are out of the loop so we read as much bytes the caller asked
	// or we reached the EOF. Check which of the two happened.
	if (total_read != sz) {
		fprintf(stderr, "Read %zu bytes, expected %zu bytes\n", total_read, sz);
		goto read_exact_error;
	}

	buffer[sz] = '\0';

	return buffer;

read_exact_error:
	free(buffer);
	return NULL;
}

// read_file_and_size: Opens <file>, determines whether it is a regular file or
// a block device and reads it accordingly.
//
// Arguments:
// 1. file:	The file to read
// 2. size:	The total size of the file
//
// Return value:
// On success it returns a buffer with all the contents of the file and updates
// the size argument to contain the total size of the file.
// On failure, it returns NULL.
char *read_file_and_size(char *file, size_t *size) {
	FILE *fp = NULL;
	struct stat st = { 0 };
	char *buf = NULL;

	DEBUG_PRINTF("Read configuration file %s\n", file);
	fp = fopen(file, "rb");
	if (!fp) {
		perror("Read configuration file");
		return NULL;
	}

	// Find the total size of the file in order to read the whole file
	// and have a limit to search in the buffer.
	if (fstat(fileno(fp), &st) != 0) {
		perror("Getting configuration file size");
		fclose(fp);
		return NULL;
	}

	// A raw block device has no size in st_size, so it is read by
	// the platform code (which only borrows the descriptor); a regular file
	// is read through the stdio stream. Only one of the two interfaces is
	// used per call, so the stdio buffer and the raw reads never disagree.
	if (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) {
		DEBUG_PRINT("Configuration is a block device\n");
		buf = read_raw_device(fileno(fp), size);
	} else {
		DEBUG_PRINTF("Total size of configuration file %ld\n", (long)st.st_size);
		buf = read_exact_size(fp, st.st_size);
		if (buf)
			*size = st.st_size;
	}
	fclose(fp);
	if (!buf) {
		fprintf(stderr, "Could not read configuration %s\n", file);
	}

	return buf;
}

// get_record_len: Measures the record that starts at the position. A record
// ends with a newline, which is not part of its length.
//
// Arguments:
// 1. position:		The start of the record.
// 2. end:		The end of the configuration buffer.
// 3. record_len:	Receives the length of the record, without the newline.
//
// Return value:
// On success, 0 is returned and record_len holds the length. The next record
// starts at position + record_len + 1.
// On failure, -1 is returned and record_len stays intact: no newline is left
// before end. urunc ends every record with a newline, so a last record
// without one means a truncated file.
static int get_record_len(ro_buf position, ro_buf end, size_t *const record_len) {
	const char *nl = NULL;

	if (position >= end) {
		return -1;
	}
	nl = memchr(position, '\n', (size_t)(end - position));
	if (nl == NULL) {
		return -1;
	}
	*record_len = (size_t)(nl - position);

	return 0;
}

// compare_marker: Checks whether a record is the given section marker. A marker
// is the whole record, so "UEEline2" is not the marker "UEE".
//
// Arguments:
// 1. record:		The start of the record.
// 2. record_len:	The length of the record.
// 3. marker:		The marker, e.g. "UEE".
//
// Return value:
// 1 if the record is the marker, 0 otherwise.
static inline int compare_marker(ro_buf record, size_t record_len, ro_buf marker) {
	return record_len == strlen(marker) && memcmp(record, marker, record_len) == 0;
}

// compare_field: Checks whether a record is the field with the given key. The
// key includes its separator, so "WD:" does not match "WDIR:/x".
//
// Arguments:
// 1. record:		The start of the record.
// 2. record_len:	The length of the record.
// 3. key:		The key of the field, e.g. "UID:" or "PATH=".
//
// Return value:
// 1 if the record is the field, 0 otherwise.
static inline int compare_field(ro_buf record, size_t record_len, ro_buf key) {
	size_t key_len = strlen(key);

	return record_len >= key_len && memcmp(record, key, key_len) == 0;
}

// count_records: Counts the records of a section, from the position up to
// the end marker of the section.
//
// Arguments:
// 1. position:		The first record after the start marker.
// 2. end:		The end of the configuration buffer.
// 3. end_marker:	The marker that ends the section, e.g. "UEE".
// 4. count:		Receives the number of records before the end marker.
//
// Return value:
// On success, 0 is returned and count holds the number of records. The count
// is at most the buffer size, because every record ends with a newline.
// On failure, -1 is returned and count stays intact: the end marker is
// missing.
static inline int count_records(ro_buf position, ro_buf end, ro_buf end_marker, size_t *const count) {
	const char *next = position;
	size_t record_len = 0;
	size_t n = 0;
	int ret = 0;

	ret = get_record_len(next, end, &record_len);
	while (ret == 0) {
		if (compare_marker(next, record_len, end_marker)) {
			*count = n;
			return 0;
		}
		n++;
		next += record_len + 1;
		ret = get_record_len(next, end, &record_len);
	}

	return -1;
}

// skip_start_marker: Moves past the start marker of a section.
//
// Arguments:
// 1. position:	The position of the section. On success, it moves past the
//		start marker and its newline.
// 2. end:	The end of the configuration buffer.
// 3. marker:	The start marker, e.g. "UES".
//
// Return value:
// On success, 0 is returned.
// On failure, -1 is returned and position stays intact: the record at the
// position is not exactly the marker, e.g. "XYZ" or "UESX", or has no
// newline, e.g. a file that ends at "UES".
static inline int skip_start_marker(char **position, ro_buf end, ro_buf marker) {
	size_t record_len = 0;
	int match = 0;
	int ret = 0;

	ret = get_record_len(*position, end, &record_len);
	if (ret != 0) {
		return -1;
	}
	match = compare_marker(*position, record_len, marker);
	if (!match) {
		return -1;
	}
	*position += record_len + 1;

	return 0;
}

// read_field: Reads the field with the given key from the record at the
// position. It terminates the record in place.
//
// Arguments:
// 1. position:	The position of the record. On success, it moves past the
//		record and its newline.
// 2. end:	The end of the configuration buffer.
// 3. key:	The key of the field, e.g. "UID:".
// 4. field:	Receives the start of the record.
//
// Return value:
// On success, 0 is returned.
// On failure, -1 is returned and position and field stay intact: the record
// has another key or no newline.
static inline int read_field(char **position, ro_buf end, ro_buf key, char **field) {
	size_t record_len = 0;
	int match = 0;
	int ret = 0;

	ret = get_record_len(*position, end, &record_len);
	if (ret != 0) {
		return -1;
	}
	match = compare_field(*position, record_len, key);
	if (!match) {
		return -1;
	}
	(*position)[record_len] = '\0';
	*field = *position;
	*position += record_len + 1;

	return 0;
}

// parse_envs: Parses a list with one string in every line. The list should begin
// with the special string "UES" and each line should contain an environment
// variable as NAME=VALUE, with a non-empty NAME. A repeated NAME is kept, in
// order, except PATH: only the last PATH is kept, after the other entries.
// The last line in the list should be the special string "UEE"
// Given such a list, it constructs an array of pointers to strings where each
// pointer points to a single environment variable. The array is properly
// formatted to be passed as the environment variables table at execve and friends.
// It is important to note, that this function will alter the given list,
// replacing the new line characters with the end of string '\0' character.
// The function allocates the array dynamically and the caller is responsible
// to free that memory.
//
// Arguments:
// 1. string_area:	The position of the list. On success, it moves past the
//			"UEE" record.
// 2. max_sz:		The max possible size of the list.
// 3. app_envs:		Receives the environment variables. The caller frees
//			app_envs->vars. app_envs->path points to the PATH entry,
//			or is NULL without one.
//
// Return value:
// 0 if the list was parsed.
// -1 if the list is missing or invalid: the first record is not exactly
// "UES", an entry has no '=' or an empty NAME, the "UEE" record is missing,
// or the allocation failed. string_area and app_envs stay intact.
int parse_envs(char **const string_area, size_t max_sz, struct env_list *const app_envs) {
	size_t total_envs = 0;
	char **env_vars = NULL;
	char *path = NULL;
	char *eq = NULL;
	ro_buf end = *string_area + max_sz;
	char *next = *string_area;
	size_t record_len = 0;
	size_t kept = 0;
	size_t i = 0;
	int ret = 0;

	ret = skip_start_marker(&next, end, "UES");
	if (ret != 0) {
		goto parse_envs_free;
	}

	ret = count_records(next, end, "UEE", &total_envs);
	if (ret != 0) {
		fprintf(stderr, "Invalid format of environment variable list. \"UEE\" was not found\n");
		return -1;
	}
	DEBUG_PRINTF("Found %zu environment variables\n", total_envs);

	// One more pointer ends the table with NULL, as execve and friends
	// require. An empty list needs no table. The check keeps the size from
	// wrapping, which a configuration of at least 1 GiB could do on a
	// 32-bit guest.
	if (total_envs >= SIZE_MAX / sizeof(char *)) {
		fprintf(stderr, "Too many environment variables\n");
		return -1;
	}
	if (total_envs > 0) {
		env_vars = malloc((total_envs + 1) * sizeof(char *));
		if (!env_vars) {
			fprintf(stderr, "Failed to allocate memory for environment variables\n");
			return -1;
		}
	}

	ret = get_record_len(next, end, &record_len);
	while (i < total_envs && ret == 0) {
		char *tmp_env = next;

		next += record_len + 1;
		tmp_env[record_len] = '\0';
		// An entry without '=' or with an empty NAME would reach execve,
		// but getenv could never find it. Such an entry fails closed
		// and stops the application start.
		eq = memchr(tmp_env, '=', record_len);
		if (eq == NULL || eq == tmp_env) {
			goto parse_envs_free;
		}
		DEBUG_PRINTF("Found env %s\n", tmp_env);
		// runc passes only the last PATH. A later PATH replaces an
		// earlier one here, and the last one is stored after the loop.
		if (compare_field(tmp_env, record_len, "PATH=")) {
			DEBUG_PRINTF("Found PATH env %s\n", tmp_env);
			path = tmp_env;
		} else {
			env_vars[kept++] = tmp_env;
		}
		i++;
		ret = get_record_len(next, end, &record_len);
	}
	// count_records found every record up to "UEE", so the loop ends with
	// next at the "UEE" record and record_len holding its length. A failed
	// measure would leave both wrong, so treat it as an error.
	if (ret != 0) {
		goto parse_envs_free;
	}
	*string_area = next + record_len + 1;
	// Add the last PATH and the NULL that ends the table. Every skipped
	// PATH left a slot free, so both fit. Unlike runc, the PATH moves to
	// the end, which changes the order but not what getenv returns. An
	// empty list has no table.
	if (env_vars) {
		if (path) {
			env_vars[kept++] = path;
		}
		env_vars[kept] = NULL;
	}
	app_envs->vars = env_vars;
	app_envs->path = path;

	return 0;

parse_envs_free:
	// env_vars is NULL until the table is allocated, so a missing or bad
	// "UES" record can come here too.
	free(env_vars);
	fprintf(stderr, "Invalid format of environment variable list\n");

	return -1;
}

// get_uint_val: Converts the value of a "KEY:VALUE" string to uint32_t.
//
// Arguments:
// 1. str:	The string to convert, in the form "KEY:VALUE".
// 2. value:	The address that receives the converted value.
//
// Return value:
// On success, 0 is returned and value holds the converted number.
// On failure, -1 is returned and value stays intact: str has no ':', the
// value is empty, does not start with a digit, has trailing characters or
// does not fit in uint32_t.
int get_uint_val(char *str, uint32_t *value) {
	char *val_str = strchr(str, ':');
	unsigned long val = 0;
	char *end = NULL;

	if (val_str == NULL) {
		// We could not find the beginning of the value string.
		fprintf(stderr, "Failed to find ':' character\n");
		return -1;
	}
	val_str ++;

	// strtoul skips leading white space and accepts a sign, turning "-1"
	// into ULONG_MAX. urunc writes only digits, so the value must start
	// with one. An empty value fails here too, on the terminating '\0'.
	if (*val_str < '0' || *val_str > '9') {
		fprintf(stderr, "Failed to find a number after ':'\n");
		return -1;
	}
	// strtoul does not clear errno on success, so a stale ERANGE would
	// reject a valid value.
	errno = 0;
	val = strtoul(val_str, &end, 10);
	// A 64-bit unsigned long holds values above UINT32_MAX without ERANGE,
	// so errno alone does not describe the failure.
	if (errno == ERANGE || val > UINT32_MAX) {
		fprintf(stderr, "Value does not fit in uint32_t\n");
		return -1;
	}
	if (*end != '\0') {
		fprintf(stderr, "Failed to convert the value to uint32_t. Got trailing characters\n");
		return -1;
	}

	*value = (uint32_t)val;

	return 0;
}

// get_string_val: Returns the value of a "KEY:VALUE" string. urunc writes
// the value right after the ':', so the value is taken verbatim, as for ARV,
// and white space after the ':' is part of the value.
//
// Arguments:
// 1. str:	The string, in the form "KEY:VALUE".
// 2. value:	Receives the start of the value, which points into str.
//
// Return value:
// On success, 0 is returned.
// On failure, -1 is returned and value stays intact: str has no ':' or the
// value is empty. Nothing is printed, because only the caller knows whether
// an empty value is an error (WD) or means "not set" (UNS fields).
int get_string_val(char *str, char **value) {
	char *val_str = strchr(str, ':');

	if (val_str == NULL) {
		// We could not find the beginning of the value string.
		return -1;
	}
	val_str++;

	if (*val_str == '\0') {
		return -1;
	}
	*value = val_str;

	return 0;
}

// parse_process_config: Parses the application execution environment
// configuration, a list with the following format:
// UCS
// UID:<uid>
// GID:<gid>
// WD:<working directory>         (an absolute path)
// TRM:<0 or 1>                   (optional, 0: no terminal is attached)
// ARC:<number of arguments>      (optional, followed by ARC lines of)
// ARV:<argument>                 (taken verbatim)
// UCE
// The fields must appear exactly in this order, as urunc writes them, so a
// missing, repeated, unknown or reordered field is an error. It alters the
// given list, replacing the new line characters with '\0', so the strings
// in the result point into the configuration buffer.
//
// Arguments:
// 1. string_area:	The position of the list. On success, it moves past the
//			"UCE" record.
// 2. max_sz:		The max possible size of the list.
// 3. pconf:		Receives the parsed configuration. The caller frees it
//			and its argv array.
//
// Return value:
// 0 if the list was parsed.
// -1 if the list is missing or invalid: the first record is not exactly
// "UCS", a field is missing, repeated, unknown or out of order, a value is
// invalid, the ARV records do not match ARC, the "UCE" record is missing,
// or an allocation failed. string_area and pconf stay intact.
int parse_process_config(char **const string_area, size_t max_sz, struct process_config **const pconf) {
	struct process_config *conf = NULL;
	ro_buf end = *string_area + max_sz;
	char *next = *string_area;
	char *field = NULL;
	uint32_t argc = 0;
	uint32_t i = 0;
	int ret = 0;

	ret = skip_start_marker(&next, end, "UCS");
	if (ret != 0) {
		fprintf(stderr, "Invalid format of application execution environment configuration\n");
		return -1;
	}

	conf = malloc(sizeof(struct process_config));
	if (!conf) {
		fprintf(stderr, "Failed to allocate memory for app execution environment config\n");
		return -1;
	}
	memset(conf, 0, sizeof(struct process_config));
	conf->wdir = NULL; // Sanity
	conf->argv = NULL;
	conf->argc = 0;

	ret = read_field(&next, end, "UID:", &field);
	if (ret != 0) {
		goto parse_process_config_free;
	}
	ret = get_uint_val(field, &(conf->uid));
	if (ret != 0) {
		fprintf(stderr, "Failed to retrieve UID information from %s\n", field);
		goto parse_process_config_free;
	}
	ret = read_field(&next, end, "GID:", &field);
	if (ret != 0) {
		goto parse_process_config_free;
	}
	ret = get_uint_val(field, &(conf->gid));
	if (ret != 0) {
		fprintf(stderr, "Failed to retrieve GID information from %s\n", field);
		goto parse_process_config_free;
	}
	ret = read_field(&next, end, "WD:", &field);
	if (ret != 0) {
		goto parse_process_config_free;
	}
	ret = get_string_val(field, &(conf->wdir));
	if (ret != 0) {
		fprintf(stderr, "Failed to retrieve WD information from %s\n", field);
		goto parse_process_config_free;
	}
	// The OCI spec requires an absolute cwd. get_string_val rejects an empty
	// value, so the first byte exists. A relative WD fails closed and stops
	// the application start.
	if (conf->wdir[0] != '/') {
		fprintf(stderr, "WD is not an absolute path\n");
		goto parse_process_config_free;
	}

	// The terminal is optional. TRM:0 means that no terminal is attached
	// to the application.
	ret = read_field(&next, end, "TRM:", &field);
	if (ret == 0) {
		uint32_t terminal = 0;

		ret = get_uint_val(field, &terminal);
		if (ret != 0 || terminal > 1) {
			fprintf(stderr, "Failed to retrieve TRM information from %s\n", field);
			goto parse_process_config_free;
		}
		conf->no_terminal = (terminal == 0);
	}

	// The command is optional: urunc writes ARC only for FreeBSD and
	// NetBSD. Without ARC, the next record must be "UCE".
	ret = read_field(&next, end, "ARC:", &field);
	if (ret == 0) {
		ret = get_uint_val(field, &argc);
		if (ret != 0) {
			fprintf(stderr, "Failed to retrieve ARC information from %s\n", field);
			goto parse_process_config_free;
		}
		// Every ARV record takes at least "ARV:" and the newline,
		// so a larger count cannot fit in the rest of the buffer.
		// Check it before the allocation.
		if ((size_t)argc > (size_t)(end - next) / (strlen("ARV:") + 1)) {
			fprintf(stderr, "ARC is larger than the rest of the configuration\n");
			goto parse_process_config_free;
		}
		// The bound above already keeps "argc + 1" from wrapping. The
		// size_t cast is a second guard: in 32 bits, argc == UINT32_MAX
		// would wrap to 0, and the ARV writes would overflow the
		// zero-size array.
		conf->argv = calloc((size_t)argc + 1, sizeof(char *));
		if (!conf->argv) {
			fprintf(stderr, "Failed to allocate memory for the application arguments\n");
			goto parse_process_config_free;
		}
		conf->argc = argc;
		// Exactly ARC arguments follow, each taken verbatim (it may
		// contain spaces or be empty).
		for (i = 0; i < argc; i++) {
			ret = read_field(&next, end, "ARV:", &field);
			if (ret != 0) {
				goto parse_process_config_free;
			}
			conf->argv[i] = field + strlen("ARV:");
			DEBUG_PRINTF("Found argument %s\n", conf->argv[i]);
		}
	}

	ret = skip_start_marker(&next, end, "UCE");
	if (ret != 0) {
		goto parse_process_config_free;
	}
	*string_area = next;
	*pconf = conf;

	return 0;

parse_process_config_free:
	// A field is missing, repeated, unknown or out of order, a value is
	// invalid, the "UCE" record is missing, or the allocation failed. The
	// message holds for all of them, and the detail comes before it.
	fprintf(stderr, "Failed to parse the application execution environment configuration\n");
	free(conf->argv);
	free(conf);
	return -1;
}

// parse_net_config: Parses the network configuration, a list with the
// following format:
// UNS
// IP:<ipv4 address>
// GW:<gateway>
// MSK:<netmask>
// UNE
// It is used by guests that can not get the network configuration from the
// kernel command line (e.g. FreeBSD). Every field is optional, but the fields
// that are present must appear in this order, each at most once, so a
// repeated, unknown or reordered field is an error. It alters the given list,
// replacing the new line characters with '\0', so the strings in the result
// point into the configuration buffer.
//
// Arguments:
// 1. string_area:	The position of the list. On success, it moves past the
//			"UNE" record.
// 2. max_sz:		The max possible size of the list.
// 3. nconf:		Receives the parsed configuration. The caller frees it.
//
// Return value:
// 0 if the list was parsed, or if the list is absent because the remaining
// bytes do not begin with "UNS". An absent list leaves string_area and nconf
// intact. A missing field and a field with an empty value stay NULL.
// -1 if the list is invalid: the first record begins with "UNS" but is not
// exactly "UNS", a field is repeated, unknown or out of order, the "UNE"
// record is missing, or the allocation failed. string_area and nconf stay
// intact.
int parse_net_config(char **const string_area, size_t max_sz, struct net_config **const nconf) {
	struct net_config *conf = NULL;
	ro_buf end = *string_area + max_sz;
	char *next = *string_area;
	char *field = NULL;
	int match = 0;
	int ret = 0;

	// The list is optional, because urunc writes it only for FreeBSD and
	// NetBSD. Only the prefix is checked here, so a damaged marker such as
	// "UNSX" fails in skip_start_marker instead of counting as absent.
	if (max_sz < 3) {
		return 0;
	}
	match = memcmp(next, "UNS", 3) == 0;
	if (!match) {
		return 0;
	}
	ret = skip_start_marker(&next, end, "UNS");
	if (ret != 0) {
		fprintf(stderr, "Invalid format of network configuration\n");
		return -1;
	}

	conf = malloc(sizeof(struct net_config));
	if (!conf) {
		fprintf(stderr, "Failed to allocate memory for network config\n");
		return -1;
	}
	memset(conf, 0, sizeof(struct net_config));
	// just for snaity
	conf->ip = NULL;
	conf->gateway = NULL;
	conf->mask = NULL;

	// A missing field and an empty value (e.g. "IP:") both mean the field
	// is not set. read_field leaves next intact when the record has another
	// key, so the same record is tried against the next key, and a record
	// that matches no key fails at "UNE". After read_field matched the key,
	// get_string_val fails only on an empty value and leaves the field NULL.
	ret = read_field(&next, end, "IP:", &field);
	if (ret == 0) {
		ret = get_string_val(field, &(conf->ip));
		if (ret != 0) {
			conf->ip = NULL;
			DEBUG_PRINT("IP is not set\n");
		}
	}
	ret = read_field(&next, end, "GW:", &field);
	if (ret == 0) {
		ret = get_string_val(field, &(conf->gateway));
		if (ret != 0) {
			conf->gateway = NULL;
			DEBUG_PRINT("GW is not set\n");
		}
	}
	ret = read_field(&next, end, "MSK:", &field);
	if (ret == 0) {
		ret = get_string_val(field, &(conf->mask));
		if (ret != 0) {
			conf->mask = NULL;
			DEBUG_PRINT("MSK is not set\n");
		}
	}

	ret = skip_start_marker(&next, end, "UNE");
	if (ret != 0) {
		goto parse_net_config_free;
	}
	DEBUG_PRINTF("Found network config ip=%s gw=%s mask=%s\n",
		     conf->ip ? conf->ip : "", conf->gateway ? conf->gateway : "",
		     conf->mask ? conf->mask : "");
	*string_area = next;
	*nconf = conf;

	return 0;

parse_net_config_free:
	// A field is repeated, unknown or out of order, or the "UNE" record is
	// missing.
	fprintf(stderr, "Invalid format of network configuration\n");
	free(conf);
	return -1;
}

// read_block_entry: Builds one block entry from its ID record and the MP
// record that follows it. It terminates both records in place, so the strings
// in the entry point into the configuration buffer.
//
// Arguments:
// 1. id:	The ID record, e.g. "ID:vol1".
// 2. id_len:	The length of the ID record.
// 3. mp:	The MP record, e.g. "MP:/data".
// 4. mp_len:	The length of the MP record.
// 5. entry:	Receives the new entry. The caller frees it.
//
// Return value:
// On success, 0 is returned.
// On failure, -1 is returned and entry stays intact: a key is not "ID:" and
// "MP:", a value is empty, or the allocation failed.
static int read_block_entry(char *const id, size_t id_len, char *const mp, size_t mp_len,
			    struct block_config **const entry) {
	struct block_config *bc = NULL;
	int match = 0;
	int ret = 0;

	match = compare_field(id, id_len, "ID:") && compare_field(mp, mp_len, "MP:");
	if (!match) {
		fprintf(stderr, "Expected an ID followed by an MP\n");
		return -1;
	}
	id[id_len] = '\0';
	mp[mp_len] = '\0';

	bc = malloc(sizeof(struct block_config));
	if (!bc) {
		fprintf(stderr, "Failed to allocate memory for a block entry\n");
		goto read_block_entry_free;
	}
	bc->id = NULL;
	bc->mountpoint = NULL;

	ret = get_string_val(id, &(bc->id));
	if (ret != 0) {
		fprintf(stderr, "Failed to retrieve block ID from %s\n", id);
		goto read_block_entry_free;
	}
	ret = get_string_val(mp, &(bc->mountpoint));
	if (ret != 0) {
		fprintf(stderr, "Failed to retrieve block mountpoint from %s\n", mp);
		goto read_block_entry_free;
	}
	DEBUG_PRINTF("Found block entry with ID %s and MP %s\n", bc->id, bc->mountpoint);
	*entry = bc;

	return 0;

read_block_entry_free:
	// bc is NULL when the allocation failed, and free(NULL) does nothing.
	free(bc);

	return -1;
}

// parse_block_config: Parses the block volume list, a list with the
// following format:
// UBS
// ID:<serial_id>
// MP:<mount_point>
// ...
// UBE
// Every volume is an ID record followed by an MP record. It alters the given
// list, replacing the new line characters with '\0', so the strings in the
// result point into the configuration buffer.
//
// Arguments:
// 1. string_area:	The position of the list. On success, it moves past the
//			"UBE" record.
// 2. max_sz:		The maximum size of the area to look for block config.
// 3. bconf:		Receives a NULL-terminated array of the volumes, or NULL
//			when the list is empty. The caller frees every entry and
//			the array.
//
// Return value:
// 0 if the list was parsed.
// -1 if the list is missing or invalid: the first record is not exactly
// "UBS", the "UBE" record is missing, an ID has no MP or an MP has no ID, a
// value is empty, or an allocation failed. string_area and bconf stay
// intact.
int parse_block_config(char **const string_area, size_t max_sz, struct block_config ***const bconf) {
	struct block_config **bentries = NULL;
	ro_buf end = *string_area + max_sz;
	char *next = *string_area;
	size_t record_len = 0;
	size_t i = 0;
	size_t fields = 0;
	size_t total_entries = 0;
	int ret = 0;

	ret = skip_start_marker(&next, end, "UBS");
	if (ret != 0) {
		goto parse_block_config_free;
	}

	ret = count_records(next, end, "UBE", &fields);
	if (ret != 0) {
		goto parse_block_config_free;
	}
	// Every block entry takes two records, an ID followed by an MP, so an
	// odd count means an ID without an MP or an MP without an ID.
	if (fields % 2 != 0) {
		fprintf(stderr, "Every ID needs an MP\n");
		goto parse_block_config_free;
	}
	// One more entry ends the array with NULL. An empty list needs no
	// array, and urunc writes one on every boot without volumes. The check
	// keeps the size from wrapping, which a configuration of at least 2 GiB
	// could do on a 32-bit guest.
	total_entries = fields / 2;
	if (total_entries >= SIZE_MAX / sizeof(struct block_config *)) {
		fprintf(stderr, "Too many block volumes\n");
		goto parse_block_config_free;
	}
	if (total_entries > 0) {
		bentries = malloc((total_entries + 1) * sizeof(struct block_config *));
		if (!bentries) {
			fprintf(stderr, "Failed to allocate memory for block entries\n");
			goto parse_block_config_free;
		}
	}
	DEBUG_PRINTF("Found %zu block entries\n", total_entries);

	ret = get_record_len(next, end, &record_len);
	while (i < total_entries && ret == 0) {
		char *id = next;
		size_t id_len = record_len;
		size_t mp_len = 0;

		next += id_len + 1;
		ret = get_record_len(next, end, &mp_len);
		if (ret != 0) {
			break;
		}
		ret = read_block_entry(id, id_len, next, mp_len, &bentries[i]);
		if (ret != 0) {
			goto parse_block_config_free;
		}
		next += mp_len + 1;
		i++;
		ret = get_record_len(next, end, &record_len);
	}
	// count_records found every record up to "UBE", so the loop ends with
	// next at the "UBE" record and record_len holding its length. A failed
	// measure would leave both wrong, so treat it as an error.
	if (ret != 0) {
		goto parse_block_config_free;
	}
	*string_area = next + record_len + 1;
	// Add NULL to indicate the end of the table with block entries. An
	// empty list has no table.
	if (bentries) {
		bentries[i] = NULL;
	}
	*bconf = bentries;

	return 0;

parse_block_config_free:
	// bentries is NULL and i is 0 until the array is allocated, so every
	// error path can come here. The message holds for a format error and
	// for a failed allocation, and the detail comes before it.
	for (size_t j = 0; j < i; j++) {
		free(bentries[j]);
	}
	free(bentries);
	fprintf(stderr, "Failed to parse the block volume mounts\n");

	return -1;
}

// free_block_config: Frees a block volume list from parse_block_config: every
// entry and the array itself. The strings in the entries point into the
// configuration buffer, so the owner of that buffer frees them.
//
// Arguments:
// 1. bconf:	The NULL-terminated list, or NULL for an empty list.
static void free_block_config(struct block_config **bconf) {
	if (!bconf) {
		return;
	}
	for (struct block_config **entry = bconf; *entry != NULL; entry++) {
		free(*entry);
	}
	free(bconf);
}

// free_parsed_config: Frees what the parsers return for one configuration.
// The strings point into the configuration buffer, so the owner of that
// buffer frees them.
//
// Arguments:
// 1. envs:	The environment table from parse_envs, or NULL.
// 2. pconf:	The process configuration from parse_process_config, with its
//		argv array, or NULL.
// 3. bconf:	The block volume list from parse_block_config, or NULL.
// 4. nconf:	The network configuration from parse_net_config, or NULL.
static void free_parsed_config(char **envs, struct process_config *pconf, struct block_config **bconf,
			       struct net_config *nconf) {
	free(envs);
	if (pconf) {
		free(pconf->argv);
	}
	free(pconf);
	free_block_config(bconf);
	free(nconf);
}

// check_padding: Checks the bytes after the last list. urunc pads a
// configuration that the guest reads from a raw device (FreeBSD, NetBSD) to
// whole 512-byte sectors, with a "PAD" record followed by newlines. Every
// other configuration ends right after the last list. Keep the check strict:
// together with the fixed list order, check_padding makes sure that every
// byte urunc wrote is read by the list urunc wrote it for.
//
// Arguments:
// 1. position:	The first byte after the last list.
// 2. max_sz:	The number of bytes left in the configuration buffer.
//
// Return value:
// 0 if nothing or only the padding follows the last list.
// -1 otherwise: an unknown or repeated list, a first record that is not
// exactly "PAD", or a byte other than a newline after the "PAD" record.
static int check_padding(char *position, size_t max_sz) {
	ro_buf end = position + max_sz;
	int ret = 0;

	if (max_sz == 0) {
		return 0;
	}
	ret = skip_start_marker(&position, end, "PAD");
	if (ret != 0) {
		return -1;
	}
	while (position < end && *position == '\n') {
		position++;
	}
	if (position != end) {
		return -1;
	}

	return 0;
}

// get_config_from_file: Reads the configuration file and parses its lists, in
// the order urunc writes them: the environment variables ("UES" to "UEE"), the
// process configuration ("UCS" to "UCE"), the block volumes ("UBS" to "UBE")
// and the optional network configuration ("UNS" to "UNE"). Only the padding
// of a raw device may follow the last list.
//
// Arguments:
// 1. file:	The name of the file that contains the configuration.
// 2. sbuf:	The variable that will hold the address of the allocated memory
//		that was used to read the configuration file. The caller is
//		responsible to free it.
//
// Return value:
// On success it returns a pointer to an instance of a struct app_exec_config
// which contains all the respective information for setting up the execution
// environment of the application. The caller frees the members with
// free_parsed_config and then the structure. On failure, it returns NULL and
// frees everything it allocated.
struct app_exec_config *get_config_from_file(char *file, char **sbuf) {
	struct env_list app_envs = { NULL, NULL };
	size_t size = 0;
	char *buf = NULL;
	struct app_exec_config *econf = NULL;
	struct process_config *pconf = NULL;
	struct block_config **bconf = NULL;
	struct net_config *nconf = NULL;
	char *conf_area = NULL;
	char *init_conf_area = NULL;
	int ret = 0;

	buf = read_file_and_size(file, &size);
	if (!buf) {
		fprintf(stderr, "Could not read file %s\n", file);
		return NULL;
	}
	conf_area = buf;

	DEBUG_PRINT("Checking for environment variables list\n");
	init_conf_area = conf_area;
	ret = parse_envs(&conf_area, size, &app_envs);
	if (ret != 0) {
		goto get_env_vars_error_free;
	}
	if (!app_envs.vars) {
		DEBUG_PRINT("No environment variables in the configuration\n");
	}
	size -= conf_area - init_conf_area;

	DEBUG_PRINT("Checking for execution environment configuration\n");
	init_conf_area = conf_area;
	ret = parse_process_config(&conf_area, size, &pconf);
	if (ret != 0) {
		goto get_env_vars_error_free;
	}
	size -= conf_area - init_conf_area;

	DEBUG_PRINT("Checking for block volumes mount configuration\n");
	init_conf_area = conf_area;
	ret = parse_block_config(&conf_area, size, &bconf);
	if (ret != 0) {
		goto get_env_vars_error_free;
	}
	if (!bconf) {
		DEBUG_PRINT("No block volumes in the configuration\n");
	}
	size -= conf_area - init_conf_area;

	DEBUG_PRINT("Checking for network configuration\n");
	init_conf_area = conf_area;
	ret = parse_net_config(&conf_area, size, &nconf);
	if (ret != 0) {
		goto get_env_vars_error_free;
	}
	size -= conf_area - init_conf_area;

	// Unexpected data fails closed and stops the application start.
	ret = check_padding(conf_area, size);
	if (ret != 0) {
		fprintf(stderr, "Invalid format of configuration. Unexpected data after the last list\n");
		goto get_env_vars_error_free;
	}

	econf = malloc(sizeof(struct app_exec_config));
	if (!econf) {
		fprintf(stderr, "Could not allocate memory for app exec config struct\n");
		goto get_env_vars_error_free;
	}

	*sbuf = buf;
	econf->envs = app_envs.vars;
	econf->path_env = app_envs.path;
	econf->pr_conf = pconf;
	econf->blk_conf = bconf;
	econf->net_conf = nconf;
	return econf;

get_env_vars_error_free:
	free_parsed_config(app_envs.vars, pconf, bconf, nconf);
	free(buf);
	return NULL;
}

// load_app_config: Reads the urunit configuration, if any. The configuration
// file is given with the URUNIT_CONFIG environment variable or, when the
// guest passes boot parameters through the kernel environment (FreeBSD), with
// the URUNIT_CONFIG kernel environment variable.
//
// Arguments:
// 1. config:		Will hold the parsed configuration, or stay untouched if
//			there is no configuration file.
// 2. config_buf:	Will hold the backing buffer of the configuration, which
//			the caller is responsible to free.
//
// Return value:
// 0 if there is no configuration or it was loaded successfully.
// Otherwise 1 is returned.
int load_app_config(struct app_exec_config **config, char **config_buf) {
	char *config_file = NULL;
	int ret = 0;
	uint8_t free_boot_var = 0;

	config_file = getenv("URUNIT_CONFIG");
	if (!config_file) {
		config_file = get_boot_var("URUNIT_CONFIG");
		free_boot_var = 1;
	}
	if (!config_file) {
		DEBUG_PRINT("No configuration file\n");
		ret = 0;
		goto exit_load_app_config;
	}

	// We need to mount sysfs to read the data from retained initrd
	ret = mount_special_fs();
	if (ret != 0) {
		fprintf(stderr, "Failed to mount special filesystems\n");
		ret = 1;
		goto exit_load_app_config;
	}
	*config = get_config_from_file(config_file, config_buf);
	if (!*config) {
		fprintf(stderr, "Failed to read the configuration from %s\n", config_file);
		ret = 1;
	}

exit_load_app_config:
	if (free_boot_var)
		free(config_file);
	return ret;
}

// manual_execvpe: Tries to implement in a simple way execvpe, since execvpe is
// only supported by glibc. The rational is to combine every path in env_path
// (which is the PATH) with the file_bin (the executable) and try to execve.
// If a combination does not succeed then we move to the next path in env_path
//
// Arguments:
// 1. env_path:	A string containing the PATH environment variable with all possible
//		directories to search for the executable.
// 2. file_bin:	The basename of the executable.
// 3. argv:	The arguments for the application.
// 4. env:	The environment variables for the application.
//
// Return value:
// On success it will never return. Otherwise, a non-zero return value
// will get returned and errno will be set appropriately.
int manual_execvpe(const char *env_path, const char *file_bin, char *const argv[], char *const env[]) {
	int status = 1;
	char *path_buf = NULL;
	const char *cur_path_end = NULL;
	const char *cur_path_start = NULL;
	char *tmp_bin_path = NULL;
	size_t env_path_len = 0;
	size_t file_bin_len = 0;

	if (!env) {
		DEBUG_PRINT("No environment variables were set, just execvp and use the current ones\n");
		// No environment variables were given. So, we can just
		// use execvp.
		execvp(file_bin, argv);
		goto manual_exec_exit;
	}

	if (*file_bin == '/' || env_path == NULL) {
		DEBUG_PRINT("Binary has full path, therefore just execvp it\n");
		// The file to execute is an absolute path.
		// Or there is no custom PATH to search for.
		// Therefore, just try to execve the given file
		execve(file_bin, argv, env);
		goto manual_exec_exit;
	}

	file_bin_len = strlen(file_bin);
	env_path_len = strlen(env_path);
	if (env_path_len <= 5) {
		fprintf(stderr, "Invalid format of custom PATH environment variable");
		goto manual_exec_exit;
	}
	// Move past "PATH+" and get to its values
	env_path += 5;
	env_path_len -= 5;

	// Allocate memory for the temporary buffer where we will construct
	// all combinations. The size should be:
	// env_path_len + '/' +file_bin_len + '\0'
	path_buf = malloc((env_path_len + file_bin_len + 2) * sizeof(char));
	if (!path_buf) {
		fprintf(stderr, "Failed to allocate memory to search binary\n");
		return 1;
	}

	// Store the basename of the executable in the end of the buffer
	// and prepend the '/' character to prepare a concatination of a
	// path from custom PATH and the basename of the executable
	// This will reduce the copies, since we only change the directory
	// that we try out each time.
	tmp_bin_path = path_buf + env_path_len;
	*(tmp_bin_path) = '/';
	memcpy(tmp_bin_path + 1, file_bin, file_bin_len);
	*(tmp_bin_path + 1 + file_bin_len) = '\0';

	// cur_path_start stores the beginning of the current path we try from custom PATH
	cur_path_start = env_path;

	do {
		char *path_attempt = NULL;
		size_t tmp_path_size = 0;

		// cur_path_end stores the end of the current path we try from custom PATH
		cur_path_end = strchr(cur_path_start, ':');
		if (!cur_path_end) {
			// We reached the last path, but strchr return NULL,
			// since the character was not found. Therefore,
			// manually set the pointer to the end of the string.
			cur_path_end = env_path + env_path_len;
		}
		tmp_path_size = cur_path_end - cur_path_start;

		// We copy right before the '/' character the current directory
		// from custom PATH
		path_attempt = (char *)memcpy(tmp_bin_path - tmp_path_size,
						cur_path_start,
						tmp_path_size);

		DEBUG_PRINTF("Trying %s\n", path_attempt);
		execve(path_attempt, argv, env);

		// Execve failed, but check the reason
		switch (errno) {
		case EACCES:
			// Permission denied and therefore, we can not execute
			// the file we found. Try the next possible path.
			//
			// TODO: However, we might want to keep this error
			// and report it if everything else fails, because the
			// error will get overwritten from the last failure.
		case ENOENT:
		case ENOTDIR:
			// The file or a directory in the path does not exist.
			// Just move to the next possible path.
			break;
		default:
			// For any other reason, just abort.
			goto manual_exec_exit_free;
		}

		// Discard the ':' character
		cur_path_start = cur_path_end + 1;

	} while (cur_path_start < (env_path + env_path_len));

	// We could not execute the binary.
manual_exec_exit_free:
	free(path_buf);
manual_exec_exit:
	// execvp/execve will only return on an error so make sure that we check
	// the errno and exit with the correct return status for the error 
	// that we encountered.
	// See: http://www.tldp.org/LDP/abs/html/exitcodes.html#EXITCODESREF
	switch (errno) {
	case ENOENT:
		status = 127;
		break;
	case EACCES:
		status = 126;
		break;
	}
	// Just a trick to print the filename in the error.
	fprintf(stderr, "exec %s ", file_bin);
	perror("failed");

	return status;
}

// setup_exec_env: Sets up the process execution environment as defined by
// the process_conf argument.
//
// Arguments:
// 1. process_conf:	The config to apply with uid/gid and CWD.
//
// Return value:
// On success 0 is returned.
// Otherwise 1 is returned.
int setup_exec_env(struct process_config *process_conf) {
	int ret = 0;

	if (!process_conf) {
		DEBUG_PRINT("Empty config, nothing to be done\n");
		return 0;
	}

	if (process_conf->no_terminal) {
		// Give the app /dev/null as stdin instead of the console, or an
		// empty pipe when /dev/null can not be opened. Both return EOF on
		// read. If both fail, the app keeps the console.
		int null_fd = open("/dev/null",
				   O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);

		if (null_fd < 0) {
			int pipe_fds[2];

			DEBUG_PRINT("Could not open /dev/null, using an empty pipe\n");
			if (pipe(pipe_fds) == 0) {
				close(pipe_fds[1]);
				null_fd = pipe_fds[0];
			}
		}
		if (null_fd < 0 || dup2(null_fd, STDIN_FILENO) < 0) {
			perror("redirect stdin");
		}
		if (null_fd > STDIN_FILENO) {
			close(null_fd);
		} else if (null_fd == STDIN_FILENO) {
			fcntl(STDIN_FILENO, F_SETFD, 0);
		}
	}

	DEBUG_PRINTF("Setting gid to %d\n", process_conf->gid);
	ret = setgid(process_conf->gid);
	if (ret < 0) {
		perror("set GID");
		return 1;
	}

	DEBUG_PRINTF("Setting uid to %d\n", process_conf->uid);
	ret = setuid(process_conf->uid);
	if (ret < 0) {
		// No need for reverting gid, since we will exit.
		perror("set UID");
		return 1;
	}

	DEBUG_PRINTF("Switching to directory %s\n", process_conf->wdir);
	ret = chdir(process_conf->wdir);
	if (ret < 0) {
		// No need for reverting gid/uid, since we will exit.
		perror("set CWD");
		return 1;
	}

	return 0;
}

int child_func(int argc, char *argv[]) {
	struct app_exec_config *app_config = NULL;
	char *app_config_buf = NULL;
	// The command line was already reassembled by spawn_app. When there is
	// none, the application command comes from the configuration instead.
	char **exec_argv = argv;
	int ret = 0;

	DEBUG_PRINT("Isolating child\n");
	// Put the child in a process group and
	// make it the foreground process if there is a tty.
	if (isolate_child()) {
		return 1;
	}

	// Load the configuration (if any) and apply everything that depends on
	// it here in the child.
	ret = load_app_config(&app_config, &app_config_buf);
	if (ret != 0) {
		fprintf(stderr, "Failed to load the configuration\n");
		return 1;
	}

	// Configure the network if the configuration provides it.
	if (app_config && app_config->net_conf) {
		DEBUG_PRINT("Configuring the network\n");
		if (configure_network(app_config->net_conf) != 0) {
			fprintf(stderr, "Failed to configure the network\n");
		}
	}

	// No command line (e.g. started by the FreeBSD kernel as init): take the
	// application command from the configuration, where every argument is
	// already separated and the array is NULL terminated.
	if (argc < 2 && app_config && app_config->pr_conf &&
	    app_config->pr_conf->argv && app_config->pr_conf->argc > 0) {
		DEBUG_PRINT("Taking the application command from the configuration\n");
		exec_argv = app_config->pr_conf->argv;
	}

	if (exec_argv[0] == NULL) {
		fprintf(stderr, "No application execute\n");
		ret = 1;
		goto child_func_free;
	}
#ifdef DEBUG
	printf("Starting app %s with the following arguments\n", exec_argv[0]);
	for (int i = 1; exec_argv[i] != NULL; i++) {
		printf("%s\n", exec_argv[i]);
	}
	printf("Environment variables\n");
	for (char **env = environ; *env != NULL; env++) {
		printf("%s\n", *env);
	}
#endif
	if (app_config) {
		ret = mount_block_vols(app_config->blk_conf);
		if (ret != 0) {
			fprintf(stderr, "Failed to mount block volumes\n");
			goto child_func_free;
		}
		ret = setup_exec_env(app_config->pr_conf);
		if (ret != 0) {
			fprintf(stderr, "Failed to set up the process execution environment\n");
			goto child_func_free;
		}
		ret = manual_execvpe(app_config->path_env, exec_argv[0], exec_argv, app_config->envs);
	} else {
		DEBUG_PRINT("No configuration, simply execvp\n");
		ret = manual_execvpe(NULL, exec_argv[0], exec_argv, NULL);
	}
	// If we returned something went wrong
child_func_free:
	if (app_config) {
		free_parsed_config(app_config->envs, app_config->pr_conf, app_config->blk_conf,
				   app_config->net_conf);
		free(app_config);
	}
	free(app_config_buf);

	return ret;
}

int spawn_app(int argc, char *argv[], pid_t *child_pid) {
	int i = 0;
	pid_t pid;
	char *new_argv[128];
	// The arguments of the app are the same as the ones for urunit, but
	// removing the urunit argv[0]. Therefore:
	int new_argc = 0;

	for (i = 1; i < argc; i++) {
		char *tmp_arg = argv[i];

		if (tmp_arg[0] == '\'') {
			// The below is safe since the tmp_arg has at least one char
			uint32_t last_char = strlen(tmp_arg) - 1;
			if (tmp_arg[last_char] == '\'') {
				new_argv[new_argc++] = argv[i];
				continue;
			}
			// This arg (and everything until we encounter a ')
			// is part of the same argument
			int j = 0;
			char buffer[1024] = {0};

			strcat(buffer, tmp_arg + 1); // skip '
			for (j = i + 1; j < argc; j++) {
				char *next_arg = argv[j];
				size_t arg_len = strlen(next_arg);
				uint32_t last_char = 0;
				uint8_t should_break = 0;
				if (arg_len == 0) {
					continue;
				}
				last_char = arg_len - 1;
				if (last_char == 0) {
					if (next_arg[last_char] == '\'') {
						should_break = 1;
						// Remove '
						next_arg[last_char] = '\0';
					}
				} else {
					if (next_arg[last_char] == '\'' && next_arg[last_char - 1] != '\'' ) {
						should_break = 1;
						// Remove '
						next_arg[last_char] = '\0';
					}
				}
				strcat(buffer, " ");
				strcat(buffer, next_arg);
				if (should_break) {
					break;
				}
			}
			new_argv[new_argc++] = strdup(buffer);
			break;
		} else if (tmp_arg[0] == '"') {
			// The below is safe since the tmp_arg has at least one char
			uint32_t last_char = strlen(tmp_arg) - 1;
			if (tmp_arg[last_char] == '"') {
				new_argv[new_argc++] = argv[i];
				continue;
			}
			// This arg (and everything until we encounter a ")
			// is part of the same argument
			int j = 0;
			char buffer[1024] = {0};

			strcat(buffer, tmp_arg + 1); // skip "
			for (j = i + 1; j < argc; j++) {
				char *next_arg = argv[j];
				size_t arg_len = strlen(next_arg);
				uint32_t last_char = 0;
				uint8_t should_break = 0;
				if (arg_len == 0) {
					continue;
				}
				last_char = arg_len - 1;
				if (last_char == 0) {
					if (next_arg[last_char] == '"') {
						should_break = 1;
						// Remove '
						next_arg[last_char] = '\0';
					}
				} else {
					if (next_arg[last_char] == '"' && next_arg[last_char - 1] != '"' ) {
						should_break = 1;
						// Remove '
						next_arg[last_char] = '\0';
					}
				}
				strcat(buffer, " ");
				strcat(buffer, next_arg);
				if (should_break) {
					break;
				}
			}
			new_argv[new_argc++] = strdup(buffer);
			break;
		} else {
			new_argv[new_argc++] = argv[i];
		}
	}
	new_argv[new_argc] = NULL;

	pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	} else if (pid == 0) {
		return child_func(argc, new_argv);
	}

	*child_pid = pid;

	return 0;
}

int reap(const pid_t child_pid, int *child_exitcode_ptr) {
	pid_t reaped_pid = 0;
	int reaped_status = 0;

	while (1) {
		reaped_pid = waitpid(-1, &reaped_status, 0);
		switch (reaped_pid) {
		case -1:
			if (errno == ECHILD) {
				break;
			}
			perror("reaping");
			return 1;

		case 0:
			break;
		default:
			DEBUG_PRINTF("Reaped process %d ", reaped_pid);
			// A child was reaped. Check whether it's the app.
			// If it is, then set the exit_code,
			if (reaped_pid == child_pid) {
				if (WIFEXITED(reaped_status)) {
					DEBUG_PRINTF("with exit status %d\n", WEXITSTATUS(reaped_status));
					// The app exited normally
					*child_exitcode_ptr = WEXITSTATUS(reaped_status);
				} else if (WIFSIGNALED(reaped_status)) {
					DEBUG_PRINTF("with exit status %d\n", WTERMSIG(reaped_status));
					/* The app was terminated. Emulate what sh / bash
					 * would do, which is to return
					 * 128 + signal number.
					 */
					*child_exitcode_ptr = 128 + WTERMSIG(reaped_status);
				} else {
					DEBUG_PRINT("with unknown exit status\n");
					return 1;
				}

				// Be safe, ensure the status code is indeed between 0 and 255.
				*child_exitcode_ptr = *child_exitcode_ptr % (STATUS_MAX - STATUS_MIN + 1);

			}
			continue;
		}
		/* If we make it here, that's because we did not continue in the switch case. */
		break;
	}

	return 0;
}

int main(int argc, char *argv[]) {
	pid_t app_pid;
	int ret = 0;
	int app_exitcode = -1;
	char *should_set_def_route = NULL;
	uint8_t free_boot_var = 0;

	// When started by the kernel as init we may have no console yet.
	setup_console();

	// The kernel may mount the root read-only (FreeBSD does); remount it
	// read-write for the application, regardless of the configuration.
	remount_root_rw();

	should_set_def_route = getenv("URUNIT_DEFROUTE");
	if (!should_set_def_route) {
		should_set_def_route = get_boot_var("URUNIT_DEFROUTE");
		free_boot_var = 1;
	}
	if (should_set_def_route) {
		DEBUG_PRINT("URUNIT_DEFROUTE was set\n");
		ret = set_default_route();
		if (ret != 0) {
			fprintf(stderr, "Failed to set default route\n");
		}
	}
	if (free_boot_var) {
		free(should_set_def_route);
	}

	DEBUG_PRINT("Setting subreaper\n");
	ret = set_subreaper();
	if (ret < 0) {
		perror("Become subreaper");
		return 1;
	}

	DEBUG_PRINT("Spawn the app\n");
	ret = spawn_app(argc, argv, &app_pid);
	if (ret) {
		fprintf(stderr, "Could not spawn app\n");
		return ret;
	}

	DEBUG_PRINT("Starting reaping loop\n");
	while (1) {
		ret = reap(app_pid, &app_exitcode);
		if (ret) {
			fprintf(stderr, "Error while reaping %d", ret);
			break;
		}

		if (app_exitcode != -1) {
			break;
		}
	}

	DEBUG_PRINT("Exiting, will reboot in order to shutdown\n");
	sync();
	unmount_external();
	request_reboot();
}
