//! Vecteurs produits par `ssh-keygen` d'OpenSSH 10.0p2 (Debian 10.0p2-7,
//! OpenSSL 3.5) le 2026-12-05, recopiés tels quels :
//!
//! - clés : `ssh-keygen -t <type> -N '' -C vecteur-…` ;
//! - clés sk-* : blobs construits à la main (pas de jeton FIDO dans le bac à
//!   sable) à partir des clés ed25519 et ecdsa-256 ci-dessous, application
//!   `ssh:` et `ssh:mayer`, puis lus par `ssh-keygen -lv` ;
//! - certificats : `ssh-keygen -s ca -I id-… -h -n
//!   'serveur.exemple.org,*.grappe.exemple.org' -z 42
//!   -V 20260101000000Z:20360101000000Z` ;
//! - empreintes et art visuel : `ssh-keygen -lv -f <fichier>.pub`.
#![allow(dead_code)]

#[derive(Debug)]
pub struct Vecteur {
    pub texte: &'static str,
    pub bits: u32,
    pub empreinte: &'static str,
    pub nom_court: &'static str,
    pub art: &'static str,
}

pub const ED25519: Vecteur = Vecteur {
    texte: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4r vecteur-ed25519",
    bits: 256,
    empreinte: "SHA256:8paA533BAa3v83lNqY2UPRHohk5wFBtcPTnc4GvTYeo",
    nom_court: "ED25519",
    art: r"+--[ED25519 256]--+
|        ..o+o.=.o|
|         o.ooo B.|
|         .+.o .o+|
|     .  .. + oo+.|
|    . + S.= ..* +|
|     o = ..o.+ =.|
|      . =.. .E+o.|
|       . .o  +...|
|           oo.   |
+----[SHA256]-----+",
};

pub const ECDSA_256: Vecteur = Vecteur {
    texte: "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBABHEqQCvM6vq6xMyelUAaMziZo+oJMSZXAKRFUUXjjr8u+JQkdoMEiYUcCPohJ6ggLQW1rsJ5n9Ix44TVyxNqY= vecteur-ecdsab256",
    bits: 256,
    empreinte: "SHA256:CFVNiQwcGTUEAfmIV0xD7eGeEzVTtSD53dfCQWEDRY8",
    nom_court: "ECDSA",
    art: r"+---[ECDSA 256]---+
|    .B@&=+o++*O. |
|    ..=.=.B. o.= |
|   ..+ o o + oEoo|
|  . o...+   . + +|
|   .  ..So     ..|
|        +        |
|         .       |
|                 |
|                 |
+----[SHA256]-----+",
};

pub const ECDSA_384: Vecteur = Vecteur {
    texte: "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBDXdJbOXMjzeQxHp9how/uxhomceeGNcbMwYxQl74wwDUuwtNWB+JfbsEcSYiCdrZ+J1wtmftp9FvdsecsPEyNv4TWg455LKR7x4Je1Kd9uGFawXonJS9kGHeg7psygbIQ== vecteur-ecdsab384",
    bits: 384,
    empreinte: "SHA256:cmdg19lhe+BNPzQH1i0I1uGcQqn3dSaqv7MwCVkPlcw",
    nom_court: "ECDSA",
    art: r"+---[ECDSA 384]---+
|          +*o+*=+|
|         o.=EBo**|
|        o.= * +o+|
|       ..=.+  o.+|
|      . S.o..o + |
|       o + .o    |
|          +.     |
|          .o.    |
|           .++   |
+----[SHA256]-----+",
};

pub const ECDSA_521: Vecteur = Vecteur {
    texte: "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAApb7hO639JL3VZ2m4pXWFfZtsrLK4nqOVy9LG3D95z2XnakY1CkI7y+JG5/hcXQ88VWf1eTXTy6bQaHsYLGn3fDQBIN7ChO0BNf1HgvFsFwrw1+q8+ERfrOpNAJ8kaBWikQup9/O2cPwXwldcW1fqASczYH/ZuECGT3wdt1VJjVtYHZQ== vecteur-ecdsab521",
    bits: 521,
    empreinte: "SHA256:5f0shse7Gxa2Kx0g25G3Y/5ZuC3giz7XvVRWrLh6UR8",
    nom_court: "ECDSA",
    art: r"+---[ECDSA 521]---+
|                 |
|               . |
|          ..    o|
|        .o+....E.|
|        S+.+=o..+|
|        . .+B* oo|
|          .=X*+o.|
|          o**=+=.|
|         .+=*=+oo|
+----[SHA256]-----+",
};

pub const RSA_1024: Vecteur = Vecteur {
    texte: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCyDKpaAx2a2XOd0gVZVMJGuVlxhThBvr44BxscHEHafdcwnvUvHyVhq68jHk7LKCphtaV5Gc10CqFvL26BfYzoK/ebKoZ9luyIWrX/MhUdFEjZstTnvVL5vmaVdWrsQcyxAO0UgHuCXad74LJ0FmbRmLV7HWSNzo0YE4WS1SLgzw== vecteur-rsab1024",
    bits: 1024,
    empreinte: "SHA256:hlmqO1f2wMKvbAtHGlgW5DN7JT0jF1KzmfWL6pf+fAE",
    nom_court: "RSA",
    art: r"+---[RSA 1024]----+
|   .o ..+ .      |
|   . . o B .     |
|    * o @   .    |
|   + + X o .E.   |
|  . o.*.S . ..   |
|     *o.=.    .  |
|    + .=.o .   . |
|    .=o.. +.  .  |
|    .++o.o..o.   |
+----[SHA256]-----+",
};

pub const RSA_3072: Vecteur = Vecteur {
    texte: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDmZid9PVGKLkMKHvWAU3WGXPSTkFsGCyWfj5Q6lPN1n8QsWWIqFs2EhBpqIzoC6zZjKgMuTYYHNGdMLW2vAcFSeCLjlsdwKlfvykfI6XYXXyor2NHPJtW/aT2iE3nkwkfGdWJ0De1MICA9K7n/VCzrEXeY1W7/Fn1mz+UGgu0u/pIb8pTqcW31CXL8K0KiEPoCZMJH+VQgYCBJxV8OMUZLLsXtP1g2wiMgDuvV6uP0g6oDuJG3EMT3uHd4dGBB2e7uUOSpJMotV+kgd3tytxUFhmHRyJ+gxodm62d7yXGpyPTdGQl5HbATWA/CuNiR3n3uCymmVciOUVoOoCqwIYqglBIUxe84KoBqQaiOCLvTZMuQXiEvMrkNY+RDBBwjgSZhAQ4T6W7tylKh2lvkhEYKqVBd4s4vgpeFXDXnLlU6UeAU8GxhafdNXI8/3tZ5rPnNArhh3BvWjqmd3L4tNnMshDVtpkQn7xbDwjXlpgtCvL9yaXiUuJIE6Dkj9ZYdp7E= vecteur-rsab3072",
    bits: 3072,
    empreinte: "SHA256:DtDgQnJwY1nDoS0KVTMQOlg/B1nrlP/nSXAk90YnGGQ",
    nom_court: "RSA",
    art: r"+---[RSA 3072]----+
|o.@BX+.    .E    |
|.X.*oB o   . o   |
|= + * *   . + o .|
|.o o * .   + o o |
|.     o S . . o  |
|       o . o .   |
|        . . o    |
|           + .   |
|            o    |
+----[SHA256]-----+",
};

pub const SK_ED25519: Vecteur = Vecteur {
    texte: "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4rAAAABHNzaDo= vecteur-sked25519",
    bits: 256,
    empreinte: "SHA256:DLmydti419SvdClh6vleGb1WmtWv92dVqIJK0GZHCUw",
    nom_court: "ED25519-SK",
    art: r"+[ED25519-SK 256]-+
|     oE. .       |
|      ..o        |
|     .o.       . |
|    . ++.    .. o|
|    .+..Soo ... =|
|     *. ooo..+ *o|
|    =.o+. oo= = o|
|   . oo..o +.. .+|
|    ..  oo+.  .o+|
+----[SHA256]-----+",
};

pub const SK_ECDSA: Vecteur = Vecteur {
    texte: "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBABHEqQCvM6vq6xMyelUAaMziZo+oJMSZXAKRFUUXjjr8u+JQkdoMEiYUcCPohJ6ggLQW1rsJ5n9Ix44TVyxNqYAAAAJc3NoOm1heWVy vecteur-skecdsa",
    bits: 256,
    empreinte: "SHA256:/NERoBJWiXGXOA2zENQJ5uMyk9RJbUy+fNJvJafU1GQ",
    nom_court: "ECDSA-SK",
    art: r"+-[ECDSA-SK 256]--+
|     .@@**oo.   E|
|     *.*X=o  . + |
|    . *.+.  . . .|
|   . o = o . +   |
|    = . S + + +  |
|     +   + + =   |
|          . +    |
|           .     |
|                 |
+----[SHA256]-----+",
};

pub const AUTORITE: Vecteur = Vecteur {
    texte: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC5TIyZ8fVh5w2SvE4/rrUmwNNJ8LxSMmFfCD2vehZYs ca-hotes",
    bits: 256,
    empreinte: "SHA256:jAncsUrJaA6oVFLIKjRrGlUJSrbuBY8bN4O2ETH1TEc",
    nom_court: "ED25519",
    art: r"+--[ED25519 256]--+
|.*=*.ooE         |
|+*B+=o.o         |
|**= *oo          |
|B**. o +         |
|=O.*. o S        |
|+ B o            |
| +               |
|                 |
|                 |
+----[SHA256]-----+",
};

pub const CERT_ED25519: Vecteur = Vecteur {
    texte: "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIMGysi8LlRfDk3gqxjVbbUXIDZ6iRVailFOywrGc6n1qAAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4rAAAAAAAAACoAAAACAAAADGlkLWtfZWQyNTUxOQAAAC8AAAATc2VydmV1ci5leGVtcGxlLm9yZwAAABQqLmdyYXBwZS5leGVtcGxlLm9yZwAAAABpVbkAAAAAAHwkXwAAAAAAAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIC5TIyZ8fVh5w2SvE4/rrUmwNNJ8LxSMmFfCD2vehZYsAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEA87rTs6FWOg1oQL7DOwFg+Vpx3MvdU1bTRXVAlLo+4jS9dcWlcewqAvsRpwR06c0ZbrlGbx/wOvGkjUSUTu5oN vecteur-ed25519",
    bits: 256,
    empreinte: "SHA256:8paA533BAa3v83lNqY2UPRHohk5wFBtcPTnc4GvTYeo",
    nom_court: "ED25519-CERT",
    art: r"+-[ED25519-CERT]--+
|        ..o+o.=.o|
|         o.ooo B.|
|         .+.o .o+|
|     .  .. + oo+.|
|    . + S.= ..* +|
|     o = ..o.+ =.|
|      . =.. .E+o.|
|       . .o  +...|
|           oo.   |
+----[SHA256]-----+",
};

pub const CERT_ECDSA_384: Vecteur = Vecteur {
    texte: "ecdsa-sha2-nistp384-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHAzODQtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgUiG82fhy1UNMzipFMVnNS+l/9XQsIOyrDuCtoKWu6zIAAAAIbmlzdHAzODQAAABhBDXdJbOXMjzeQxHp9how/uxhomceeGNcbMwYxQl74wwDUuwtNWB+JfbsEcSYiCdrZ+J1wtmftp9FvdsecsPEyNv4TWg455LKR7x4Je1Kd9uGFawXonJS9kGHeg7psygbIQAAAAAAAAAqAAAAAgAAAA5pZC1rX2VjZHNhYjM4NAAAAC8AAAATc2VydmV1ci5leGVtcGxlLm9yZwAAABQqLmdyYXBwZS5leGVtcGxlLm9yZwAAAABpVbkAAAAAAHwkXwAAAAAAAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIC5TIyZ8fVh5w2SvE4/rrUmwNNJ8LxSMmFfCD2vehZYsAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEB+XvlKHKY4UpCMBL8yb67xz8goUjWaTyiszkVSFh0x2q+LUaF2NiZSsGojFhCRclc/WV2fUuewA2Uw8r5rAkoO vecteur-ecdsab384",
    bits: 384,
    empreinte: "SHA256:cmdg19lhe+BNPzQH1i0I1uGcQqn3dSaqv7MwCVkPlcw",
    nom_court: "ECDSA-CERT",
    art: r"+[ECDSA-CERT 384]-+
|          +*o+*=+|
|         o.=EBo**|
|        o.= * +o+|
|       ..=.+  o.+|
|      . S.o..o + |
|       o + .o    |
|          +.     |
|          .o.    |
|           .++   |
+----[SHA256]-----+",
};

pub const CERT_RSA_3072: Vecteur = Vecteur {
    texte: "ssh-rsa-cert-v01@openssh.com AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgn4decatMkK0wDuwIOlS6sOGqxLNNKZGGhDUq7RFXuTYAAAADAQABAAABgQDmZid9PVGKLkMKHvWAU3WGXPSTkFsGCyWfj5Q6lPN1n8QsWWIqFs2EhBpqIzoC6zZjKgMuTYYHNGdMLW2vAcFSeCLjlsdwKlfvykfI6XYXXyor2NHPJtW/aT2iE3nkwkfGdWJ0De1MICA9K7n/VCzrEXeY1W7/Fn1mz+UGgu0u/pIb8pTqcW31CXL8K0KiEPoCZMJH+VQgYCBJxV8OMUZLLsXtP1g2wiMgDuvV6uP0g6oDuJG3EMT3uHd4dGBB2e7uUOSpJMotV+kgd3tytxUFhmHRyJ+gxodm62d7yXGpyPTdGQl5HbATWA/CuNiR3n3uCymmVciOUVoOoCqwIYqglBIUxe84KoBqQaiOCLvTZMuQXiEvMrkNY+RDBBwjgSZhAQ4T6W7tylKh2lvkhEYKqVBd4s4vgpeFXDXnLlU6UeAU8GxhafdNXI8/3tZ5rPnNArhh3BvWjqmd3L4tNnMshDVtpkQn7xbDwjXlpgtCvL9yaXiUuJIE6Dkj9ZYdp7EAAAAAAAAAKgAAAAIAAAANaWQta19yc2FiMzA3MgAAAC8AAAATc2VydmV1ci5leGVtcGxlLm9yZwAAABQqLmdyYXBwZS5leGVtcGxlLm9yZwAAAABpVbkAAAAAAHwkXwAAAAAAAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIC5TIyZ8fVh5w2SvE4/rrUmwNNJ8LxSMmFfCD2vehZYsAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEAalfN/wfOLOaIiqRclQxEe5m492DMrKrp4lCZXlqUYkJRP/rJghbQDgSvVqx1LTvRP4Vg3ZQ9aAXSBGhU+Pt8D vecteur-rsab3072",
    bits: 3072,
    empreinte: "SHA256:DtDgQnJwY1nDoS0KVTMQOlg/B1nrlP/nSXAk90YnGGQ",
    nom_court: "RSA-CERT",
    art: r"+-[RSA-CERT 3072]-+
|o.@BX+.    .E    |
|.X.*oB o   . o   |
|= + * *   . + o .|
|.o o * .   + o o |
|.     o S . . o  |
|       o . o .   |
|        . . o    |
|           + .   |
|            o    |
+----[SHA256]-----+",
};

pub const CERT_SK_ED25519: Vecteur = Vecteur {
    texte: "sk-ssh-ed25519-cert-v01@openssh.com AAAAI3NrLXNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAICmH1aq/IEAnr2IiCNwJavgE7O1jvEEtKWJRl6C98lf7AAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4rAAAABHNzaDoAAAAAAAAAKgAAAAIAAAAIaWQtc2tfZWQAAAAvAAAAE3NlcnZldXIuZXhlbXBsZS5vcmcAAAAUKi5ncmFwcGUuZXhlbXBsZS5vcmcAAAAAaVW5AAAAAAB8JF8AAAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACAuUyMmfH1YecNkrxOP661JsDTSfC8UjJhXwg9r3oWWLAAAAFMAAAALc3NoLWVkMjU1MTkAAABAFt2wovReMbu3/3rcrPJu/OTXoyCiR31H6uUmqyc32b7uVW1rr998nhWem4UKAPtIeZlrW81le4WoqDgTM+r/CA== vecteur-sked25519",
    bits: 256,
    empreinte: "SHA256:DLmydti419SvdClh6vleGb1WmtWv92dVqIJK0GZHCUw",
    nom_court: "ED25519-SK-CERT",
    art: r"+[ED25519-SK-CERT-+
|     oE. .       |
|      ..o        |
|     .o.       . |
|    . ++.    .. o|
|    .+..Soo ... =|
|     *. ooo..+ *o|
|    =.o+. oo= = o|
|   . oo..o +.. .+|
|    ..  oo+.  .o+|
+----[SHA256]-----+",
};

pub const CERT_SK_ECDSA: Vecteur = Vecteur {
    texte: "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com AAAAK3NrLWVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgXkNXI7EDaTA6h4jTGgDQE+vX6eoWU7KFgHtv1fSXb0MAAAAIbmlzdHAyNTYAAABBBABHEqQCvM6vq6xMyelUAaMziZo+oJMSZXAKRFUUXjjr8u+JQkdoMEiYUcCPohJ6ggLQW1rsJ5n9Ix44TVyxNqYAAAAJc3NoOm1heWVyAAAAAAAAACoAAAACAAAACGlkLXNrX2VjAAAALwAAABNzZXJ2ZXVyLmV4ZW1wbGUub3JnAAAAFCouZ3JhcHBlLmV4ZW1wbGUub3JnAAAAAGlVuQAAAAAAfCRfAAAAAAAAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgLlMjJnx9WHnDZK8Tj+utSbA00nwvFIyYV8IPa96FliwAAABTAAAAC3NzaC1lZDI1NTE5AAAAQA4Ux5kIOLf6z9YFYJt7aJ8lLulMc9e/sC3xS+mq6XlqaHPiLYq4eu40Dhcv5mwaYOmoJhYghRoYLLpLriCTBgs= vecteur-skecdsa",
    bits: 256,
    empreinte: "SHA256:/NERoBJWiXGXOA2zENQJ5uMyk9RJbUy+fNJvJafU1GQ",
    nom_court: "ECDSA-SK-CERT",
    art: r"+-[ECDSA-SK-CERT]-+
|     .@@**oo.   E|
|     *.*X=o  . + |
|    . *.+.  . . .|
|   . o = o . +   |
|    = . S + + +  |
|     +   + + =   |
|          . +    |
|           .     |
|                 |
+----[SHA256]-----+",
};

pub const TOUS: &[&Vecteur] = &[
    &ED25519,
    &ECDSA_256,
    &ECDSA_384,
    &ECDSA_521,
    &RSA_1024,
    &RSA_3072,
    &SK_ED25519,
    &SK_ECDSA,
    &AUTORITE,
    &CERT_ED25519,
    &CERT_ECDSA_384,
    &CERT_RSA_3072,
    &CERT_SK_ED25519,
    &CERT_SK_ECDSA,
];

/// Certificat de la clé ED25519 par AUTORITE : certificat d'usager (sans -h).
pub const CERT_USAGER: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIDbZPdW7IX+SZbK3Ta9V2uz+Vi7YsMAmYQqB8FMJJfZ5AAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4rAAAAAAAAAAAAAAABAAAABnVzYWdlcgAAABcAAAATc2VydmV1ci5leGVtcGxlLm9yZwAAAABpVbkAAAAAAHwkXwAAAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACAuUyMmfH1YecNkrxOP661JsDTSfC8UjJhXwg9r3oWWLAAAAFMAAAALc3NoLWVkMjU1MTkAAABAPbVO8zkhbYjeFV7jBQyO98foe7T5txQEdE8kVj5gjS7vtDlaIOIKNtBS3wCQZZhLP3wDdudA6Uvq17yiLS3VCQ== vecteur-ed25519";

/// Certificat de la clé ED25519 par AUTORITE : -V 20200101000000Z:20210101000000Z.
pub const CERT_EXPIRE: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIK13IMkH6o+eLR31+s0bQ2VnRQmOxE+W0D2iPztKDiEAAAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4rAAAAAAAAAAAAAAACAAAABmV4cGlyZQAAABcAAAATc2VydmV1ci5leGVtcGxlLm9yZwAAAABeC+EAAAAAAF/uZgAAAAAAAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIC5TIyZ8fVh5w2SvE4/rrUmwNNJ8LxSMmFfCD2vehZYsAAAAUwAAAAtzc2gtZWQyNTUxOQAAAECDvgBjKhEASGrR/fMY9EpjAtVsXMtM5WKTNW3qfGcnFqNYndXzUJfe+ouOvWh/bmD653fDK7HTGpK/eaCu5WEJ vecteur-ed25519";

/// Certificat de la clé ED25519 par AUTORITE : sans -n.
pub const CERT_SANS_PRINCIPAL: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIPeBAbMX/EyCQDELMSC08eSxPcxs3EnseSDkeK1GjVSaAAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4rAAAAAAAAAAAAAAACAAAACHNhbnNub21zAAAAAAAAAAAAAAAA//////////8AAAAAAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIC5TIyZ8fVh5w2SvE4/rrUmwNNJ8LxSMmFfCD2vehZYsAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEAkSiN3mmX9OfSnrjlP/xuFppmifREBFQ4KhjHVxbRkKV2zIyMQjr5KZAY1Vj3XFBF+1TATHAETrF/j2n0plggH vecteur-ed25519";

/// Certificat de la clé ED25519 par AUTORITE : -O critical:force-command=ls.
pub const CERT_OPTION_CRITIQUE: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAID0SATfNrrgC4MRbYL4yb8xigPggJsNmB5B5xLeLqJ3jAAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4rAAAAAAAAAAAAAAACAAAABm9wdGlvbgAAABcAAAATc2VydmV1ci5leGVtcGxlLm9yZwAAAAAAAAAA//////////8AAAAbAAAADWZvcmNlLWNvbW1hbmQAAAAGAAAAAmxzAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIC5TIyZ8fVh5w2SvE4/rrUmwNNJ8LxSMmFfCD2vehZYsAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEC2dKdgRyVLuSFQtsPvVfESqUKGHtq7vzDjbnLgPeYZPqRcqX+7ReRGeCMJ0l1ezl1f4o42KGXvh/QevzWdi7sJ vecteur-ed25519";

/// Fichier en clair puis haché par `ssh-keygen -H` (clé ED25519).
pub const NOMS_EN_CLAIR: [&str; 4] = [
    "serveur.exemple.org",
    "[serveur.exemple.org]:2222",
    "192.0.2.7",
    "[2001:db8::1]:22022",
];
pub const FICHIER_HACHE: &str = "|1|/xUGAGRfb0vNMBt2VJnxKbIA3N4=|IoqOlF3NcxZEpm5BBgkiIEjtTDk= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4r\n|1|Mthmt3pL3B8vtct2CX97+5iwvvg=|+XXG1oagg3/xJ0FzLCB2IGTRR54= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4r\n|1|+971khJF5wrVuLv5xN98rXCybXU=|92Z87PaDBXsj6a1rle2aO9rnEZQ= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4r\n|1|u7fqA/2NZmusjIDCg7ZCWl3ZjUo=|sEOspuxtr5a5Cn3bIVHu7/pT71M= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4r\n";
