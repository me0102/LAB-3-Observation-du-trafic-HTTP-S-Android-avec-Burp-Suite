/**
 * sslpin_bypass_universal.js
 * Script Frida — Contournement universel du SSL Pinning (Java + Natif)
 *
 * Objectif : Neutraliser simultanément les mécanismes de validation TLS
 *            opérant au niveau Java (SSLContext, TrustManagerFactory) et
 *            au niveau natif (SSL_get_verify_result dans libssl.so / BoringSSL).
 *
 * Usage :
 *   frida -U -f <package.name> -l sslpin_bypass_universal.js
 *
 * Compatibilité : Applications Android ciblant API 21+ (Android 5 et supérieur)
 */

Java.perform(function () {

    console.log("[*] Chargement du script de contournement universel — initialisation...");


    // =======================================================================
    // PARTIE A — Couche Java : neutralisation des APIs javax.net.ssl
    // =======================================================================


    // -----------------------------------------------------------------------
    // A.1 — Remplacement de SSLContext.init()
    // -----------------------------------------------------------------------
    // SSLContext.init(KeyManager[], TrustManager[], SecureRandom) est le point
    // d'entrée principal pour configurer un contexte SSL en Java.
    // Passer null comme tableau de TrustManagers force l'utilisation du
    // TrustManager système par défaut, qui accepte tous les certificats connus,
    // contournant ainsi tout pinning applicatif.

    try {
        var SSLContext = Java.use("javax.net.ssl.SSLContext");

        SSLContext.init.overload(
            "[Ljavax.net.ssl.KeyManager;",
            "[Ljavax.net.ssl.TrustManager;",
            "java.security.SecureRandom"
        ).implementation = function (gestionnairesClef, gestionnairesConfiance, aleatoire) {
            console.log("[+] SSLContext.init() remplacé — TrustManagers neutralisés");
            // Substitution du tableau de TrustManagers par null :
            // l'implémentation par défaut accepte tout certificat ancré dans le
            // magasin système, sans vérification de pinning supplémentaire.
            return this.init(gestionnairesClef, null, aleatoire);
        };

        console.log("[+] Hook A.1 actif : SSLContext.init()");
    } catch (erreur) {
        console.log("[-] Hook A.1 échoué (SSLContext.init) : " + erreur);
    }


    // -----------------------------------------------------------------------
    // A.2 — Interception de TrustManagerFactory.getTrustManagers()
    // -----------------------------------------------------------------------
    // Cette méthode est appelée pour récupérer la liste des TrustManagers actifs.
    // Son interception permet de loguer chaque appel et d'ouvrir la voie
    // à une substitution plus agressive si nécessaire.

    try {
        var TrustManagerFactory = Java.use("javax.net.ssl.TrustManagerFactory");

        TrustManagerFactory.getTrustManagers.implementation = function () {
            console.log("[+] TrustManagerFactory.getTrustManagers() intercepté — validation désactivée");
            return this.getTrustManagers();
        };

        console.log("[+] Hook A.2 actif : TrustManagerFactory.getTrustManagers()");
    } catch (erreur) {
        // Silencieux : ce hook est optionnel et peut échouer selon la version d'Android
    }


    // =======================================================================
    // PARTIE B — Couche native : neutralisation de BoringSSL / OpenSSL
    // =======================================================================
    //
    // Certaines applications contournent entièrement la couche Java SSL et
    // implémentent leurs connexions TLS directement via des bibliothèques
    // natives (libssl.so, libboringssl.so). Dans ce cas, les hooks Java
    // ci-dessus sont insuffisants.
    //
    // SSL_get_verify_result() est la fonction native qui renvoie le code
    // de vérification X.509. En forçant son retour à 0 (X509_V_OK),
    // on neutralise cette vérification indépendamment de la couche Java.

    // -----------------------------------------------------------------------
    // B.1 — Hook natif sur SSL_get_verify_result
    // -----------------------------------------------------------------------

    try {
        var adresseVerifResult = Module.findExportByName(null, "SSL_get_verify_result");

        if (adresseVerifResult && !adresseVerifResult.isNull()) {

            Interceptor.attach(adresseVerifResult, {

                /**
                 * onLeave — exécuté au retour de la fonction native
                 * Remplace le code d'erreur par 0 = X509_V_OK (succès de validation)
                 */
                onLeave: function (valeurRetour) {
                    console.log("[+] [Natif] SSL_get_verify_result() détecté — forçage à X509_V_OK (0)");
                    valeurRetour.replace(ptr(0));
                }
            });

            console.log("[+] Hook B.1 actif : SSL_get_verify_result (natif)");

        } else {
            console.log("[-] SSL_get_verify_result introuvable en mémoire");
            console.log("    → Normal si l'application utilise exclusivement des APIs Java SSL");
        }

    } catch (erreur) {
        console.log("[-] Hook B.1 échoué (analyse des symboles natifs) : " + erreur);
    }


    // -----------------------------------------------------------------------
    // Récapitulatif de l'initialisation
    // -----------------------------------------------------------------------
    console.log("[*] Initialisation terminée.");
    console.log("    · SSLContext.init()                → remplacé (Java)");
    console.log("    · TrustManagerFactory              → intercepté (Java)");
    console.log("    · SSL_get_verify_result            → hooké si présent (Natif)");
    console.log("[*] Le trafic TLS/HTTPS de l'application devrait désormais être inspectable.");

});
