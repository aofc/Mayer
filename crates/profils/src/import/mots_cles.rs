//! Classement des mots-clés de `ssh_config` (OpenSSH 10.x).
//!
//! Seuls les mots-clés de classe [`Classe::Importe`] alimentent un profil.
//! Le classement des autres ne sert qu'au rapport : aucun n'est appliqué.

/// Mot-clé importé dans un profil (ou suivi pour l'évaluation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Cle {
    HostName,
    Port,
    User,
    ProxyJump,
    /// Jamais importé ni exécuté ; suivi seulement parce qu'il entre en
    /// concurrence avec `ProxyJump` (le premier des deux l'emporte).
    ProxyCommand,
    ServerAliveInterval,
    ServerAliveCountMax,
    ConnectTimeout,
    Kex,
    Ciphers,
    Macs,
    HostKeyAlgorithms,
    PubkeyAlgorithms,
    LocalForward,
    RemoteForward,
    DynamicForward,
}

/// Classe d'un mot-clé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Classe {
    Host,
    Match,
    Include,
    Importe(Cle),
    /// Exécution de commande ou chargement de code local.
    Execution,
    /// Identité ou agent : à rattacher au coffre.
    Identite,
    /// Ouvre une porte (redirections d'agent ou X11, multiplexage,
    /// commande distante, envoi d'environnement…).
    Dangereux,
    /// Réglage de sécurité fixé par Mayer, jamais par un profil.
    Impose,
    /// Connu, hors liste blanche, sans enjeu de sécurité.
    NonPrisEnCharge,
    Inconnu,
}

/// Classe d'un mot-clé (en minuscules) et son nom canonique.
pub(crate) fn classer(mot_cle: &str) -> (Classe, Option<&'static str>) {
    use Classe::*;
    let (classe, nom) = match mot_cle {
        "host" => (Host, "Host"),
        "match" => (Match, "Match"),
        "include" => (Include, "Include"),

        "hostname" => (Importe(Cle::HostName), "HostName"),
        "port" => (Importe(Cle::Port), "Port"),
        "user" => (Importe(Cle::User), "User"),
        "proxyjump" => (Importe(Cle::ProxyJump), "ProxyJump"),
        "serveraliveinterval" => (Importe(Cle::ServerAliveInterval), "ServerAliveInterval"),
        "serveralivecountmax" => (Importe(Cle::ServerAliveCountMax), "ServerAliveCountMax"),
        "connecttimeout" => (Importe(Cle::ConnectTimeout), "ConnectTimeout"),
        "kexalgorithms" => (Importe(Cle::Kex), "KexAlgorithms"),
        "ciphers" => (Importe(Cle::Ciphers), "Ciphers"),
        "macs" => (Importe(Cle::Macs), "MACs"),
        "hostkeyalgorithms" => (Importe(Cle::HostKeyAlgorithms), "HostKeyAlgorithms"),
        "pubkeyacceptedalgorithms" => (Importe(Cle::PubkeyAlgorithms), "PubkeyAcceptedAlgorithms"),
        "pubkeyacceptedkeytypes" => (Importe(Cle::PubkeyAlgorithms), "PubkeyAcceptedKeyTypes"),
        "localforward" => (Importe(Cle::LocalForward), "LocalForward"),
        "remoteforward" => (Importe(Cle::RemoteForward), "RemoteForward"),
        "dynamicforward" => (Importe(Cle::DynamicForward), "DynamicForward"),

        "proxycommand" => (Execution, "ProxyCommand"),
        "localcommand" => (Execution, "LocalCommand"),
        "permitlocalcommand" => (Execution, "PermitLocalCommand"),
        "knownhostscommand" => (Execution, "KnownHostsCommand"),
        "pkcs11provider" => (Execution, "PKCS11Provider"),
        "smartcarddevice" => (Execution, "SmartcardDevice"),
        "securitykeyprovider" => (Execution, "SecurityKeyProvider"),
        "proxyusefdpass" => (Execution, "ProxyUseFdpass"),
        "xauthlocation" => (Execution, "XAuthLocation"),

        "identityfile" => (Identite, "IdentityFile"),
        "certificatefile" => (Identite, "CertificateFile"),
        "identityagent" => (Identite, "IdentityAgent"),

        "forwardagent" => (Dangereux, "ForwardAgent"),
        "forwardx11" => (Dangereux, "ForwardX11"),
        "forwardx11trusted" => (Dangereux, "ForwardX11Trusted"),
        "controlmaster" => (Dangereux, "ControlMaster"),
        "controlpath" => (Dangereux, "ControlPath"),
        "controlpersist" => (Dangereux, "ControlPersist"),
        "remotecommand" => (Dangereux, "RemoteCommand"),
        "tunnel" => (Dangereux, "Tunnel"),
        "tunneldevice" => (Dangereux, "TunnelDevice"),
        "gatewayports" => (Dangereux, "GatewayPorts"),
        "permitremoteopen" => (Dangereux, "PermitRemoteOpen"),
        "sendenv" => (Dangereux, "SendEnv"),
        "setenv" => (Dangereux, "SetEnv"),
        "streamlocalbindunlink" => (Dangereux, "StreamLocalBindUnlink"),
        "forkafterauthentication" => (Dangereux, "ForkAfterAuthentication"),
        "enablesshkeysign" => (Dangereux, "EnableSSHKeysign"),
        "hostbasedauthentication" => (Dangereux, "HostbasedAuthentication"),
        "gssapidelegatecredentials" => (Dangereux, "GSSAPIDelegateCredentials"),
        "nohostauthenticationforlocalhost" => (Dangereux, "NoHostAuthenticationForLocalhost"),
        "clearallforwardings" => (Impose, "ClearAllForwardings"),

        "stricthostkeychecking" => (Impose, "StrictHostKeyChecking"),
        "userknownhostsfile" => (Impose, "UserKnownHostsFile"),
        "globalknownhostsfile" => (Impose, "GlobalKnownHostsFile"),
        "verifyhostkeydns" => (Impose, "VerifyHostKeyDNS"),
        "checkhostip" => (Impose, "CheckHostIP"),
        "canonicalizehostname" => (Impose, "CanonicalizeHostname"),
        "canonicaldomains" => (Impose, "CanonicalDomains"),
        "canonicalizefallbacklocal" => (Impose, "CanonicalizeFallbackLocal"),
        "canonicalizemaxdots" => (Impose, "CanonicalizeMaxDots"),
        "canonicalizepermittedcnames" => (Impose, "CanonicalizePermittedCNAMEs"),
        "updatehostkeys" => (Impose, "UpdateHostKeys"),
        "revokedhostkeys" => (Impose, "RevokedHostKeys"),
        "hashknownhosts" => (Impose, "HashKnownHosts"),
        "hostkeyalias" => (Impose, "HostKeyAlias"),
        "batchmode" => (Impose, "BatchMode"),
        "passwordauthentication" => (Impose, "PasswordAuthentication"),
        "kbdinteractiveauthentication" => (Impose, "KbdInteractiveAuthentication"),
        "kbdinteractivedevices" => (Impose, "KbdInteractiveDevices"),
        "challengeresponseauthentication" => (Impose, "ChallengeResponseAuthentication"),
        "numberofpasswordprompts" => (Impose, "NumberOfPasswordPrompts"),
        "preferredauthentications" => (Impose, "PreferredAuthentications"),
        "pubkeyauthentication" => (Impose, "PubkeyAuthentication"),
        "identitiesonly" => (Impose, "IdentitiesOnly"),
        "addkeystoagent" => (Impose, "AddKeysToAgent"),
        "casignaturealgorithms" => (Impose, "CASignatureAlgorithms"),
        "hostbasedacceptedalgorithms" => (Impose, "HostbasedAcceptedAlgorithms"),
        "requiredrsasize" => (Impose, "RequiredRSASize"),
        "exitonforwardfailure" => (Impose, "ExitOnForwardFailure"),
        "escapechar" => (Impose, "EscapeChar"),
        "enableescapecommandline" => (Impose, "EnableEscapeCommandline"),
        "requesttty" => (Impose, "RequestTTY"),
        "sessiontype" => (Impose, "SessionType"),
        "stdinnull" => (Impose, "StdinNull"),
        "streamlocalbindmask" => (Impose, "StreamLocalBindMask"),
        "forwardx11timeout" => (Impose, "ForwardX11Timeout"),
        "gssapiauthentication" => (Impose, "GSSAPIAuthentication"),

        "compression" => (NonPrisEnCharge, "Compression"),
        "tcpkeepalive" => (NonPrisEnCharge, "TCPKeepAlive"),
        "connectionattempts" => (NonPrisEnCharge, "ConnectionAttempts"),
        "loglevel" => (NonPrisEnCharge, "LogLevel"),
        "logverbose" => (NonPrisEnCharge, "LogVerbose"),
        "syslogfacility" => (NonPrisEnCharge, "SyslogFacility"),
        "addressfamily" => (NonPrisEnCharge, "AddressFamily"),
        "bindaddress" => (NonPrisEnCharge, "BindAddress"),
        "bindinterface" => (NonPrisEnCharge, "BindInterface"),
        "ipqos" => (NonPrisEnCharge, "IPQoS"),
        "rekeylimit" => (NonPrisEnCharge, "RekeyLimit"),
        "visualhostkey" => (NonPrisEnCharge, "VisualHostKey"),
        "fingerprinthash" => (NonPrisEnCharge, "FingerprintHash"),
        "ignoreunknown" => (NonPrisEnCharge, "IgnoreUnknown"),
        "tag" => (NonPrisEnCharge, "Tag"),
        "channeltimeout" => (NonPrisEnCharge, "ChannelTimeout"),
        "obscurekeystroketiming" => (NonPrisEnCharge, "ObscureKeystrokeTiming"),
        "warnweakcrypto" => (NonPrisEnCharge, "WarnWeakCrypto"),
        "versionaddendum" => (NonPrisEnCharge, "VersionAddendum"),
        "refuseconnection" => (NonPrisEnCharge, "RefuseConnection"),
        "gssapikeyexchange" => (NonPrisEnCharge, "GSSAPIKeyExchange"),
        "gssapiclientidentity" => (NonPrisEnCharge, "GSSAPIClientIdentity"),
        "gssapiserveridentity" => (NonPrisEnCharge, "GSSAPIServerIdentity"),
        "gssapirenewalforcesrekey" => (NonPrisEnCharge, "GSSAPIRenewalForcesRekey"),
        "gssapitrustdns" => (NonPrisEnCharge, "GSSAPITrustDns"),
        "useroaming" => (NonPrisEnCharge, "UseRoaming"),
        "protocol" => (NonPrisEnCharge, "Protocol"),
        "cipher" => (NonPrisEnCharge, "Cipher"),
        "rsaauthentication" => (NonPrisEnCharge, "RSAAuthentication"),
        "rhostsrsaauthentication" => (NonPrisEnCharge, "RhostsRSAAuthentication"),
        "useprivilegedport" => (NonPrisEnCharge, "UsePrivilegedPort"),

        _ => return (Inconnu, None),
    };
    (classe, Some(nom))
}

/// Valeur neutre (celle que Mayer impose de toute façon) d'un mot-clé
/// d'exécution, d'identité ou dangereux : `none`, ou `no` pour les mots-clés
/// booléens. Pour `ProxyCommand`, `LocalCommand`, `KnownHostsCommand`,
/// `RemoteCommand`… seul `none` est neutre : `no` serait une commande.
pub(crate) fn valeur_neutre(canon: Option<&str>, args: &[String]) -> bool {
    let [a] = args else { return false };
    if a.eq_ignore_ascii_case("none") {
        return true;
    }
    let booleen = matches!(
        canon,
        Some(
            "PermitLocalCommand"
                | "ProxyUseFdpass"
                | "ForwardAgent"
                | "ForwardX11"
                | "ForwardX11Trusted"
                | "ControlMaster"
                | "ControlPersist"
                | "Tunnel"
                | "GatewayPorts"
                | "StreamLocalBindUnlink"
                | "ForkAfterAuthentication"
                | "EnableSSHKeysign"
                | "HostbasedAuthentication"
                | "GSSAPIDelegateCredentials"
                | "NoHostAuthenticationForLocalhost"
        )
    );
    booleen && a.eq_ignore_ascii_case("no")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portes_fermees() {
        for k in [
            "proxycommand",
            "localcommand",
            "permitlocalcommand",
            "knownhostscommand",
            "pkcs11provider",
            "securitykeyprovider",
        ] {
            assert_eq!(classer(k).0, Classe::Execution, "{k}");
        }
        assert_eq!(classer("identityfile").0, Classe::Identite);
        assert_eq!(classer("forwardagent").0, Classe::Dangereux);
        assert_eq!(classer("controlmaster").0, Classe::Dangereux);
        assert_eq!(classer("stricthostkeychecking").0, Classe::Impose);
        assert_eq!(classer("x-inconnu"), (Classe::Inconnu, None));
    }
}
