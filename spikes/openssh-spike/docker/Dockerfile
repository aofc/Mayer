# sshd OpenSSH récent (Alpine 3.23 => OpenSSH 10.2p1) pour le spike russh (copie dans le spike openssh, + Subsystem sftp).
FROM alpine:3.23
RUN apk add --no-cache openssh-server bash \
 && adduser -D -s /bin/sh spike \
 && sed -i 's/^spike:!/spike:*/' /etc/shadow \
 && mkdir -p /etc/ssh/keys /etc/ssh/authorized_keys /var/empty
COPY sshd_common.conf sshd_*.conf /etc/ssh/spike/
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22 2222 2223 2224 2225 2226
ENTRYPOINT ["/entrypoint.sh"]
