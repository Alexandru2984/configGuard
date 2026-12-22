# Asks a real kernel what random nftables rules do. The kernel runs in an emulator inside a container
# without a network, so neither the firewall nor the modules of the host are involved.
#
# See docs/development.md.
FROM debian:trixie-slim AS machine
RUN apt-get update && apt-get install --yes --no-install-recommends \
        iproute2 kmod linux-image-cloud-amd64 nftables python3
RUN cp /boot/vmlinuz-* /kernel && rm -rf /boot/* /usr/share/doc /usr/share/locale /usr/share/man /var/lib/apt/lists/*
COPY ask.py /ask.py
COPY <<'EOF' /init
#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc && mount -t sysfs sys /sys && mount -t devtmpfs dev /dev
echo 1 > /proc/sys/kernel/printk
modprobe dummy && ip link add eth0 type dummy && ip link set lo up && ip link set eth0 up
ip address add 192.0.2.1/32 dev eth0 && ip route add default dev eth0
ip address add 2001:db8:ffff::1/128 dev eth0 nodad && ip -6 route add default dev eth0
python3 /ask.py > /answers 2>&1
echo; echo BEGIN; cat /answers; echo; echo END
# Turning the machine off prints a message, which must not end up between the answers.
python3 -c 'import termios; termios.tcdrain(1)'
echo o > /proc/sysrq-trigger; sleep 9
EOF
RUN chmod +x /init

FROM debian:trixie-slim
RUN apt-get update && apt-get install --yes --no-install-recommends cpio qemu-system-x86 zstd
COPY --from=machine / /machine/
RUN mv /machine/kernel /kernel && cd /machine && find . -xdev | cpio --create --format=newc --quiet | zstd -q -1 > /initrd
ENV SEED=1
CMD ["sh", "-c", "timeout 300 qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -nographic -no-reboot -nic none -kernel /kernel -initrd /initrd -append 'console=ttyS0 quiet panic=-1 rdinit=/init seed='$SEED | tr -d '\\r' | sed -n '/^BEGIN$/,/^END$/p' | sed '1d;$d'"]
