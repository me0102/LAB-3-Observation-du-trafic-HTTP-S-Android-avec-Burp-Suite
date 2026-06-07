/**
 * sslpin_bypass_native.js
 * Hook natif Frida — Neutralisation de SSL_get_verify_result dans libssl.so
 *
 * Objectif : Intercepter la fonction native SSL_get_verify_result() exportée
 *            par libssl.so et forcer son code de retour à X509_V_OK (0),
 *            faisant croire au code appelant que chaque certificat est valide.
 *
 * Usage :
 *   frida -U -f <package.name> -l sslpin_bypass_native.js
 *
 * Compatibilité : Android (BoringSSL / OpenSSL), libssl.so
 */


/**
 * instrumenterFonctionNative()
 *
 * Localise un export natif dans une bibliothèque partagée et y pose
 * un hook Frida via Interceptor.attach(). L'exécution est différée
 * via Script.nextTick() pour garantir que le runtime natif est prêt.
 *
 * @param {string} nomFonction - Nom du symbole à hooker
 * @param {string|null} nomBibliotheque - Nom de la bibliothèque (.so) contenant le symbole
 */
function instrumenterFonctionNative(nomFonction, nomBibliotheque) {

    Script.nextTick(function () {
        try {

            var adresseSymbole = null;

            // Résolution de l'adresse du symbole :
            // On privilégie Module.findExportByName() qui est plus portable.
            // Si indisponible (cas d'initialisation tardive), on passe par
            // Process.findModuleByName() comme solution de repli.

            if (typeof Module !== "undefined" && typeof Module.findExportByName === "function") {
                adresseSymbole = Module.findExportByName(nomBibliotheque || null, nomFonction);
            } else {
                // Repli : résolution via le handle de module explicite
                var module = Process.findModuleByName(nomBibliotheque);
                if (module) {
                    adresseSymbole = module.findExportByName(nomFonction);
                }
            }

            // Abandon si le symbole est introuvable en mémoire
            if (!adresseSymbole || adresseSymbole.isNull()) {
                console.log("[*] Symbole introuvable en mémoire : " + nomFonction);
                return;
            }

            // Pose du hook sur la fonction résolue
            Interceptor.attach(adresseSymbole, {

                /**
                 * onLeave — exécuté au retour de la fonction native
                 *
                 * SSL_get_verify_result() renvoie normalement un code d'erreur X509.
                 * On remplace la valeur de retour par 0 (= X509_V_OK), ce qui
                 * indique au code appelant que la chaîne de certificats est valide.
                 */
                onLeave: function (valeurRetour) {
                    if (nomFonction === "SSL_get_verify_result") {
                        console.log("[+] SSL_get_verify_result() intercepté — retour forcé à X509_V_OK (0)");
                        valeurRetour.replace(ptr(0)); // 0 = validation réussie
                    }
                }
            });

            console.log("[+] Hook natif posé sur : " + nomFonction + " (" + (nomBibliotheque || "toutes les libs") + ")");

        } catch (erreur) {
            console.log("[-] Erreur lors de l'instrumentation de " + nomFonction + " : " + erreur.message);
        }
    });
}


// -----------------------------------------------------------------------
// Point d'entrée — Instrumentation de SSL_get_verify_result dans libssl.so
// -----------------------------------------------------------------------
//
// SSL_get_verify_result() est définie dans la bibliothèque TLS native (BoringSSL
// sur Android, OpenSSL sur d'autres systèmes). Elle retourne le résultat de la
// vérification de la chaîne de certification X.509.
//
// En forçant ce retour à 0 (X509_V_OK), on neutralise la vérification
// de certificat au niveau de la couche native, indépendamment de la couche Java.

instrumenterFonctionNative("SSL_get_verify_result", "libssl.so");
