# urunit: A minimal init for Linux guests in urunc

This repository contains the code of `urunit`, a simple init process designed
for Linux guests running over [urunc](https://github.com/nubificus/urunc). It
acts as a reaper and correctly prepares and forwards command-line arguments
to the target application.

### Features

The key features of `urunit` are:

- Parsing and grouping multi-word arguments from Linux kernel boot parameters.
- Launching and waiting for the target application until it terminates.
- Reaping all zombie processes.
- Setting the default route to eth0, if `URUNIT_DEFROUTE` environment variable
  is set.
- Reading and setting the environment variables for an application from a file.
- Reading and setting the execution environment configuration for a process from a file.
- Reading and mounting attached block devices defined in the configuration file.
- Reacting to a guest power-button or Ctrl+Alt+Del event (Linux only) by sending
  `SIGTERM` to the application and, after 5 seconds, `SIGKILL` to whatever is
  still running, then unmounting and shutting down.

## Building

Building `urunit` is as simple as running `make`, but make sure that `make` and
a C compiler is installed. In particular:

- `make static`: builds `urunit` as a statically-linked binary
- `make static_debug`: builds `urunit` as a statically-linked binary enabling debug messages
- `make dynamic`: builds `urunit` as a dynamically-linked binary
- `make dynamic_debug`: builds `urunit` as a dynamically-linked binary enabling debug messages


> **NOTE**: The default build target is `make static`, hence running `make`
> will build `urunit` statically.

## Usage

To use `urunit`, prefix it before the application you want to run.
For instance, to run a `ls` command:

```
urunit ls
```

There are no arguments specifically for `urunit`. The first argument is treated
as the application to execute with the rest passed as arguments to that
application.

### Multi-word CLI arguments

One of the main purposes of `urunit` is to support multi-word CLI arguments
passed via `urunc` to an application in a Linux VM. Since the Linux kernel
cannot differentiate multi-word arguments in boot parameters (treating each
word as a separate argument), `urunc` follows a convention: multi-word arguments
are enclosed in single quotes. `urunit` then reassembles them properly before
execution.

For example, running:

```
urunit echo `hello world`
```

will result in `echo` receiving a single argument: `hello world`.

### Urunit configuration file

In order to configure the execution environment for an application, `urunit`
accepts a specific configuration file. The configuration file can contain the
following information:

- The list of the environment variables to set for the application
- The configuration for the process execution environment.
- The application command to execute, when `urunit` is started without a
  command line (optional).
- The list of mounts of block devices. Each block device is defined by its
  serial id and it will get mounted in the defined mountpoint.
- The network configuration (IP address, gateway and netmask) for guests
  that can not get it from the kernel command line (optional).

The file can be specified to `urunit` setting the `URUNIT_CONFIG`
environment variable with the path to the configuration file.

The supported format of the configuration file is the following:

```
UES
<NAME>=<VALUE>
...
UEE
UCS
UID:<uid_for_the_application>
GID:<gid_for_the_application>
WD:<working_directory>
TRM:<0_or_1>
ARC:<number_of_application_arguments>
ARV:<application_argument>
...
UCE
UBS
ID:<serial_id>
MP:<mountpoint>
...
UBE
UNS
IP:<ipv4_address>
GW:<gateway>
MSK:<netmask>
UNE
```

`urunit` accepts only this layout, as `urunc` writes it. Every line, including
the last one, ends with a newline. The `UES`, `UCS` and `UBS` sections are
required and appear in the order above, while the `UNS` section is optional. A
section with no entries has only its two marker lines. Inside `UCS`, `UID`,
`GID` and `WD` appear exactly once and in this order, and `WD` is an absolute
path. After the last section, the file may only continue with a `PAD` line and
further newlines, which `urunc` writes to fill a raw device. A configuration
that breaks these rules stops the application start.

A value starts right after the `:` and is taken verbatim, so a space after
the `:` becomes part of the value. `UID`, `GID` and `ARC` hold unsigned
decimal numbers that fit in 32 bits, written with digits only. `TRM` holds `0`
or `1`. `ID` and `MP` must not be empty.

Each line of the `UES` section is one environment variable in the form
`NAME=VALUE`. `NAME` must not be empty, but `VALUE` may be. A repeated `NAME`
is passed to the application as is, except `PATH`: `urunit` passes only the
last `PATH`, as runc does, and uses it to find the application. Unlike
`urunit`, runc passes only the last value of every other repeated `NAME` too.
An empty `UES` section leaves the application with the environment of `urunit`.

Inside the `UCS` section, the application command is optional: `ARC` holds the
number of arguments and is followed by exactly that many `ARV` lines, one per
argument, each taken verbatim. It is used when `urunit` is started without a
command line, in which case the command from the configuration is executed.

`TRM` is also optional and comes after `WD`. Its name follows the `terminal`
field of the OCI runtime spec. `urunc` writes `TRM:0` when the container has
neither a terminal nor stdin attached, and `urunit` then gives the application
`/dev/null` as stdin. Without `TRM`, or with `TRM:1`, the application keeps the
console as stdin, so a container with stdin attached still gets its input.

The `UNS` section is optional and provides the network configuration for
guests that can not get it from the kernel command line: `IP` is the IPv4
address, `GW` the gateway and `MSK` the netmask. Each field is optional, but
the fields that are present keep this order and appear at most once. A missing
field or an empty value (e.g. `IP:`) leaves the field unset.

## Installation

Using one of the following methods, we can install `urunit` either in a
container image or in any other supported target.

### Building from source

Simply running:

```
make
make install
```

will build and install `urunit` at /usr/local/bin/`. You can override the
installation path using the `PREFIX` variable.

### Downloading prebuilt binaries

Each release includes statically linked binaries for x86_64 and aarch64.
Download and install with:

```
wget -O /usr/local/bin/urunit https://github.com/nubificus/urunit/releases/download/v0.1.0/urunit_x86_64
chmod +x /usr/local/bin/urunit
```

### Using a container image

For easier distribution of `urunit`, the
`harbor.nbfc.io/nubificus/urunit:latest` contains a statically built version of `urunit` at `/urunit`. To extract it into another container:

```
FROM harbor.nbfc.io/nubificus/urunit:latest AS urunit
...
COPY --from=urunit /urunit /urunit
```
