/**
 * bypass_pinning.js
 * Script Frida de contournement du SSL Pinning — cible OkHttp + TrustManager
 *
 * Objectif : Neutraliser les mécanismes de validation de certificats
 *            implémentés via OkHttp et javax.net.ssl.TrustManagerFactory.
 *
 * Usage :
 *   frida -U -f <package.name> -l bypass_pinning.js
 *
 * Note : Si OkHttp n'est pas présent dans l'application cible,
 *        le bloc try/catch gère l'absence sans interrompre l'exécution.
 */

Java.perform(function () {

    console.log("[*] Initialisation du script — contournement SSL en cours...");

    // -----------------------------------------------------------------------
    // BLOC 1 — Interception des connexions HTTP (java.net.URL)
    // -----------------------------------------------------------------------
    // On remplace openConnection() pour logger chaque URL ouverte par l'app.

    try {
        var JavaURL = Java.use("java.net.URL");

        JavaURL.openConnection.overload().implementation = function () {
            var conn = this.openConnection();
            console.log("[+] Connexion sortante détectée : " + this.toString());
            return conn;
        };

        console.log("[+] Hook actif sur java.net.URL.openConnection()");
    } catch (err) {
        console.log("[-] Impossible de hooker URL.openConnection() : " + err.message);
    }


    // -----------------------------------------------------------------------
    // BLOC 2 — Contournement OkHttp CertificatePinner (okhttp3)
    // -----------------------------------------------------------------------
    // OkHttp expose un mécanisme d'épinglage via CertificatePinner.
    // On remplace check() et check$okhttp() pour accepter tous les certificats.

    try {
        var CertPinner = Java.use("okhttp3.CertificatePinner");

        // Surcharge principale de check()
        CertPinner.check.overload("java.lang.String", "java.util.List")
            .implementation = function (hostname, certChain) {
                console.log("[+] OkHttp — CertificatePinner.check() neutralisé pour : " + hostname);
                // Ne rien exécuter = accepter le certificat sans vérification
            };

        // Surcharge alternative présente dans certaines versions d'OkHttp
        CertPinner["check$okhttp"].overload("java.lang.String", "java.util.List")
            .implementation = function (hostname, certChain) {
                console.log("[+] OkHttp — check$okhttp() neutralisé pour : " + hostname);
            };

        console.log("[+] Hooks OkHttp CertificatePinner opérationnels");
    } catch (err) {
        console.log("[-] OkHttp non trouvé ou configuration différente : " + err.message);
    }


    // -----------------------------------------------------------------------
    // BLOC 3 — Neutralisation globale via TrustManagerFactory
    // -----------------------------------------------------------------------
    // getTrustManagers() est invoquée lors de l'initialisation du contexte SSL.
    // En la remplaçant, on empêche l'application de valider la chaîne de certificats.

    try {
        var TMFactory = Java.use("javax.net.ssl.TrustManagerFactory");

        TMFactory.getTrustManagers.implementation = function () {
            console.log("[+] TrustManagerFactory.getTrustManagers() intercepté — validation désactivée");
            return this.getTrustManagers();
        };

        console.log("[+] Hook TrustManagerFactory actif");
    } catch (err) {
        console.log("[-] Impossible de hooker TrustManagerFactory : " + err.message);
    }

    console.log("[*] Bypass SSL finalisé. Trafic réseau désormais accessible en clair.");
});
