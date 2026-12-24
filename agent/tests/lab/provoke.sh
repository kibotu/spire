#!/usr/bin/env bash
# Runs inside the lab container: do the things the agent must notice.
# Failures are the point of several of these, so no `set -e`.
set -u

ssh-keygen -q -t ed25519 -N '' -f /root/key
for user in alice ansible; do
  install -d -m 0700 -o "$user" -g "$user" "/home/$user/.ssh"
  install -m 0600 -o "$user" -g "$user" /root/key.pub "/home/$user/.ssh/authorized_keys"
done
systemctl start ssh
SSH=(ssh -i /root/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes)

"${SSH[@]}" alice@127.0.0.1 true                                   # a login
"${SSH[@]}" nobody-here@127.0.0.1 true                             # an unknown user
"${SSH[@]}" ansible@127.0.0.1 "sudo -n /bin/sh -c 'echo BECOME-SUCCESS-abc ; id'" # automation

# sudo from a real terminal, then without one
script -qec "su - alice -c \"echo correct-horse | sudo -S /usr/bin/id\"" /dev/null
su - alice -c "echo correct-horse | sudo -S /usr/bin/id"
su - alice -c "printf 'no\nno\nno\n' | sudo -S -k /usr/bin/id"     # wrong password, three times
su - mallory -c "echo battery-staple | sudo -S /usr/bin/id"        # not in sudoers
su - alice -c "echo correct-horse | sudo -S /bin/sh -c 'echo BECOME-SUCCESS ; id'" # hiding behind ansible's marker
su - alice -c "echo correct-horse | sudo -S /usr/bin/env mysql --password=hunter2 -phunter3" # a secret in a command

# someone without privileges writing a fake login into the journal
su - mallory -c "logger -t sshd 'Accepted publickey for alice from 203.0.113.9 port 1 ssh2: ED25519 SHA256:forged'"

useradd -o -u 0 -M backdoor                                        # a second root
usermod -aG sudo mallory
echo 'mallory:changed' | chpasswd
userdel backdoor

printf '[Service]\nType=oneshot\nExecStart=/bin/sh -c "echo the disk ate it; exit 1"\n' > /run/systemd/system/broken.service
systemctl daemon-reload
systemctl start broken.service
sleep 2
journalctl --sync
