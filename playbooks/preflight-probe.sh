# Run through a fresh authenticated SSH transport. Report only fixed fields.
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
emit() { printf '%s=%s\n' "$1" "$2"; }
release() { awk -F= -v key="$1" '$1 == key {gsub(/"/, "", $2); print $2; exit}' /etc/os-release; }

emit os "$(release ID)"
emit version "$(release VERSION)"
emit architecture "$(uname -m)"
emit python "$(/usr/bin/python3 -I -c 'import sys; print(".".join(map(str, sys.version_info[:3])))' 2>/dev/null)"
if [ "$(id -u)" = 0 ]; then
    emit administration root
else
    emit administration unavailable
fi

emit cpu "$(getconf _NPROCESSORS_ONLN)"
emit memory_kib "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
emit root_available_kib "$(df -Pk / | awk 'NR == 2 {print $4}')"
emit default_route "$(ip -o route show default 2>/dev/null | awk 'NR == 1 {print "present"}')"
emit default_route_v6 "$(ip -o -6 route show default 2>/dev/null | awk 'NR == 1 {print "present"}')"
emit dns "$(timeout 5 getent ahosts localhost >/dev/null 2>&1 && printf 'localhost-resolved')"
emit resolver_config "$(awk '$1 == "nameserver" { print "present"; exit }' /etc/resolv.conf)"
emit utc "$(date -u +%FT%TZ)"
emit clock_synchronized "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"
emit resolved-active "$(systemctl is-active systemd-resolved.service 2>/dev/null)"
emit resolved-stub "$([ "$(awk '$1 == "nameserver" && $2 == "127.0.0.53" { print "yes"; exit }' /etc/resolv.conf)" = yes ] && printf yes)"
for package in openssh-server docker.io docker-ce podman ufw firewalld; do
    emit "$package" "$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$package" 2>/dev/null | sed -n 's/^installed //p')"
done
for service in docker podman ufw firewalld; do
    emit "$service-active" "$(systemctl is-active "$service" 2>/dev/null)"
done
emit complete yes
