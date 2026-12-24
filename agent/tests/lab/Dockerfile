# A disposable Debian machine with a real init, journal, sshd and sudo: the
# agent is tested against what these programs actually write, not against
# what we remember them writing.
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus libpam-systemd openssh-server openssh-client \
      sudo jq curl ca-certificates iproute2 procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash alice && useradd -m -s /bin/bash mallory && useradd -m -s /bin/bash ansible \
 && echo 'alice:correct-horse' | chpasswd && echo 'mallory:battery-staple' | chpasswd \
 && echo 'alice ALL=(ALL) ALL' > /etc/sudoers.d/alice \
 && echo 'ansible ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ansible \
 && chmod 0440 /etc/sudoers.d/* \
 && mkdir -p /var/log/journal

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
