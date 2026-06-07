# Atelier Pratique #15 — Inspection du Trafic TLS/HTTPS sur Android et Contournement du SSL Pinning

**Domaine :** Sécurité Mobile / Pentest Android  
**Niveau :** Intermédiaire → Avancé  
**Durée :** 2 à 3 heures  
**Environnement de test :** Frida 17.9.1 · Burp Suite Community Edition v2024.5.5 · Émulateur Android (AVD 5554)

---

## Sommaire

1. [Objectifs pédagogiques](#objectifs-pédagogiques)
2. [Prérequis](#prérequis)
3. [Environnement et outillage](#environnement-et-outillage)
4. [Applications utilisées](#applications-utilisées)
5. [Architecture du laboratoire](#architecture-du-laboratoire)
6. [Déroulement des manipulations](#déroulement-des-manipulations)
   - [Manipulation 1 — Mise en place du proxy Burp Suite](#manipulation-1--mise-en-place-du-proxy-burp-suite)
   - [Manipulation 2 — Premier hook Frida sur UnCrackable1](#manipulation-2--premier-hook-frida-sur-uncrackable1)
   - [Manipulation 3 — Contournement SSL sur InsecureBankV2 (script générique)](#manipulation-3--contournement-ssl-sur-insecurebankv2-script-générique)
   - [Manipulation 4 — Script ciblé OkHttp](#manipulation-4--script-ciblé-okhttp)
   - [Manipulation 5 — Paramétrage du serveur dans l'application](#manipulation-5--paramétrage-du-serveur-dans-lapplication)
   - [Manipulation 6 — Hook avancé sur TrustManager](#manipulation-6--hook-avancé-sur-trustmanager)
   - [Manipulation 7 — Instrumentation native de libcrypto.so](#manipulation-7--instrumentation-native-de-libcryptoso)
   - [Manipulation 8 — Capture du trafic dans Burp Suite](#manipulation-8--capture-du-trafic-dans-burp-suite)
7. [Bilan et résultats](#bilan-et-résultats)
8. [Notions fondamentales](#notions-fondamentales)
9. [Obstacles rencontrés et résolutions](#obstacles-rencontrés-et-résolutions)
10. [Recommandations pour la production](#recommandations-pour-la-production)
11. [Bibliographie](#bibliographie)

---

## Objectifs pédagogiques

Cet atelier vise à acquérir une maîtrise concrète des techniques d'inspection du trafic chiffré TLS/HTTPS sur des applications Android, en exploitant l'instrumentation dynamique via Frida pour neutraliser les protections de type SSL Pinning.

À l'issue de cet atelier, l'apprenant sera en mesure de :

- ✅ Injecter des scripts JavaScript dans un processus Android actif grâce à Frida
- ✅ Déployer un script de contournement SSL générique (`sslpin_bypass_universal.js`)
- ✅ Développer un script Frida sur mesure ciblant OkHttp ou `SSLContext`
- ✅ Intercepter `TrustManagerFactory.getTrustManagers()` pour neutraliser la validation de certificats
- ✅ Instrumenter les fonctions natives de `libcrypto.so` (X509, handshake TLS)
- ✅ Déployer Burp Suite en tant que proxy d'interception HTTP/HTTPS
- ✅ Capturer et analyser du trafic applicatif en clair

---

## Prérequis

### Connaissances attendues

- Fondamentaux de la plateforme Android (structure APK, cycle de vie des activités, fichier manifest)
- Compréhension des protocoles TLS/SSL et des principes PKI (infrastructure à clé publique)
- Notions de JavaScript pour la lecture et l'écriture de scripts Frida
- Expérience de base avec un proxy HTTP tel que Burp Suite

### Logiciels requis

| Outil | Version | Rôle |
|---|---|---|
| Android Studio + AVD | Dernière stable | Environnement d'émulation Android |
| Frida | 17.9.1 | Framework d'instrumentation dynamique |
| frida-tools | Dernière stable | Interface en ligne de commande Frida |
| Burp Suite Community | v2024.5.5 | Proxy d'interception et d'analyse |
| Python | 3.11+ | Exécution des utilitaires Frida |
| ADB | Dernière stable | Pont de débogage Android |

### Mise en place de l'environnement

```bash
# Installer Frida et ses outils associés
pip install frida frida-tools

# Contrôler la version active
frida --version
# Résultat attendu : 17.9.1

# Vérifier la reconnaissance de l'émulateur par ADB
adb devices
# Résultat attendu : emulator-5554   device
```

> 📷 *Capture 1 — Sortie de `adb devices` confirmant la connexion à l'émulateur*

```bash
# Démarrage du serveur Frida sur l'émulateur (droits root nécessaires)
adb root
adb push frida-server /data/local/tmp/
adb shell chmod +x /data/local/tmp/frida-server
adb shell /data/local/tmp/frida-server &
```

> **Note :** L'adresse `10.0.2.2` correspond au point d'entrée vers la machine hôte depuis l'émulateur Android virtuel (AVD). Il s'agit d'une adresse de loopback spécifique à l'émulateur.

---

## Applications utilisées

### 1. OWASP MSTG UnCrackable1

| Attribut | Valeur |
|---|---|
| Identifiant de package | `owasp.mstg.uncrackable1` |
| Activité principale | `sg.vantagepoint.uncrackable1.MainActivity` |
| Origine | OWASP Mobile Security Testing Guide |
| Objectif | Application délibérément vulnérable pour pratiquer la rétro-ingénierie et le contournement de protections de sécurité |

### 2. InsecureBankV2

| Attribut | Valeur |
|---|---|
| Identifiant de package | `com.android.insecurebankv2` |
| Activité principale | `com.android.insecurebankv2.LoginActivity` |
| Origine | Dépôt GitHub InsecureBankv2 |
| Objectif | Application bancaire intentionnellement trouée, couvrant les principales vulnérabilités du classement OWASP Mobile Top 10 |

---

## Déroulement des manipulations

### Manipulation 1 — Mise en place du proxy Burp Suite

Burp Suite Community Edition est configuré pour intercepter l'ensemble du trafic HTTP et HTTPS transitant depuis l'émulateur.

**Paramétrage de Burp Suite :**
- Listener activé sur `0.0.0.0:8080`
- Certificat CA Burp exporté puis installé dans le magasin de certificats système de l'émulateur

**Paramétrage réseau de l'émulateur :**

InsecureBankV2 intègre une interface dédiée à la configuration du serveur backend :

| Paramètre | Valeur |
|---|---|
| Adresse IP serveur | `10.0.2.2` ← adresse hôte depuis l'AVD |
| Port serveur | `8888` |

> 📷 *Capture 5 — Interface FilePref d'InsecureBankV2 permettant de renseigner les coordonnées du serveur*

**Application du proxy système Android :**

```bash
adb shell settings put global http_proxy 10.0.2.2:8080
```

---

### Manipulation 2 — Premier hook Frida sur UnCrackable1

Première injection Frida à l'aide du script de contournement universel, appliquée à l'application OWASP UnCrackable1.

**Commande utilisée :**

```powershell
frida -U -f owasp.mstg.uncrackable1 -l sslpin_bypass_universal.js
```

**Sortie console :**

```
Connected to Android Emulator 5554 (id=emulator-5554)
Spawned `owasp.mstg.uncrackable1`. Resuming main thread!
[Android Emulator 5554::owasp.mstg.uncrackable1 ]-> [+] Frida script loaded successfully
[+] Activity resumed: sg.vantagepoint.uncrackable1.MainActivity
```

✅ **Résultat :** Le script s'est initialisé correctement. L'application s'est lancée normalement avec le hook fonctionnel.

> 📷 *Capture 2 — Console Frida confirmant le chargement du script sur UnCrackable1*

---

### Manipulation 3 — Contournement SSL sur InsecureBankV2 (script générique)

Application du même script universel sur InsecureBankV2. Le comportement observé diffère selon l'implémentation SSL interne de chaque application.

**Commande utilisée :**

```powershell
frida -U -f com.android.insecurebankv2 -l sslpin_bypass_universal.js
```

**Tentative 1 — Chargement initial :**

```
[+] Frida script loaded successfully
[+] Activity resumed: com.android.insecurebankv2.LoginActivity
```

> 📷 *Capture 3 — Script chargé, hook pas encore déclenché*

**Tentative 2 — Activation du hook SSLContext :**

```
[+] SSL bypass: SSLContext.init patched
```

✅ **Résultat :** Le remplacement de `SSLContext.init` est opérationnel. Toute validation de certificat passant par cette méthode est désormais court-circuitée.

> 📷 *Capture 4 — Console Frida avec confirmation du patch SSL*

---

### Manipulation 4 — Script ciblé OkHttp

Tentative de contournement via un script Frida développé spécifiquement pour la bibliothèque réseau OkHttp, très répandue dans les applications Android modernes.

**Commande utilisée :**

```powershell
frida -U -f com.android.insecurebankv2 -l C:\Users\lenovo\Desktop\bypass_pinning.js
```

**Sortie console :**

```
[*] Script Frida chargé. Début du bypass...
[-] OkHttp non trouvé ou configuration différente.
```

⚠️ **Observation :** InsecureBankV2 ne repose pas sur OkHttp. L'application s'appuie sur `HttpsURLConnection` ou une implémentation SSL native, rendant ce vecteur inopérant.

> 📷 *Capture 5 — Résultat négatif : OkHttp absent dans l'application cible*

**Extrait du script `bypass_pinning.js` :**

```javascript
Java.perform(function() {
    console.log("[*] Script Frida chargé. Début du bypass...");
    
    try {
        var OkHttpClient = Java.use("okhttp3.OkHttpClient");
        OkHttpClient.Builder.prototype.build.overload().implementation = function() {
            console.log("[+] OkHttp Builder.build() intercepté");
            return this.build();
        };
    } catch(e) {
        console.log("[-] OkHttp non trouvé ou configuration différente.");
    }
});
```

---

### Manipulation 5 — Paramétrage du serveur dans l'application

InsecureBankV2 propose une interface graphique (FilePref) permettant de renseigner les coordonnées du serveur backend directement depuis l'application.

**Valeurs renseignées :**

| Champ | Valeur |
|---|---|
| Adresse IP serveur | `10.0.2.2` |
| Port serveur | `8888` |

L'adresse `10.0.2.2` redirige le flux vers la machine hôte sur laquelle tourne Burp Suite, permettant ainsi l'interception des requêtes sortantes.

> 📷 *Capture 6 — Interface FilePref sur l'émulateur Android avec les paramètres configurés*

---

### Manipulation 6 — Hook avancé sur TrustManager

Déploiement d'un script de contournement réseau global ciblant `TrustManagerFactory.getTrustManagers()`, méthode Java centrale dans la chaîne de validation des certificats TLS.

**Sortie observée dans la console Frida :**

```
[*] Injection du bypass réseau global...
[+] [SSL] Bypass TrustManagerFactory.getTrustManagers()
```

**Technique employée :**

```javascript
Java.perform(function() {
    console.log("[*] Injection du bypass réseau global...");
    
    var TrustManagerFactory = Java.use("javax.net.ssl.TrustManagerFactory");
    TrustManagerFactory.getTrustManagers.implementation = function() {
        console.log("[+] [SSL] Bypass TrustManagerFactory.getTrustManagers()");
        return [createPermissiveTrustManager()];
    };
});
```

✅ **Résultat :** Ce hook opère à un niveau d'abstraction inférieur et neutralise les implémentations SSL qui n'invoquent pas directement `SSLContext.init`.

> 📷 *Capture 7 — Console Frida avec log confirmant l'activation du hook TrustManager*

---

### Manipulation 7 — Instrumentation native de libcrypto.so

Utilisation de `frida-trace` pour instrumenter l'ensemble des 805 fonctions exportées par `libcrypto.so`, bibliothèque OpenSSL native intégrée dans Android.

**Commande utilisée :**

```powershell
frida-trace -U -f com.android.insecurebankv2 -I "libcrypto.so"
```

**Sortie console :**

```
Started tracing 805 functions. Web UI available at http://localhost:52910/
X509_get_signature_nid: Auto-generated handler at "__handlers__\libcrypto.so\X509_get_signature_nid.js"
X509_sign: Auto-generated handler at "__handlers__\libcrypto.so\X509_sign.js"
X509_gmtime_adj: Auto-generated handler at "__handlers__\libcrypto.so\X509_gmtime_adj.js"
X509_STORE_set_purpose: Auto-generated handler at "...\X509_STORE_set_purpose.js"
...
opening handshake failed
Traceback: websockets.asyncio.server — conn_handler
```

⚠️ **Remarque :** L'erreur WebSocket concerne uniquement l'interface graphique Web UI de frida-trace. Elle n'impacte pas les logs CLI ni le traçage des fonctions.

> 📷 *Capture 8 — Liste des handlers X509 générés automatiquement par frida-trace*

**Exemples de fonctions tracées :**

| Fonction | Description |
|---|---|
| `X509_sign` | Signature d'un certificat X.509 |
| `X509_get_signature_nid` | Identification de l'algorithme de signature |
| `X509_STORE_set_purpose` | Définition de l'usage attendu du certificat |
| `X509_VERIFY_PARAM_set_trust` | Paramètre de confiance pour la vérification |
| `X509_issuer_name_hash_old` | Calcul du hash de l'émetteur (format historique) |

---

### Manipulation 8 — Capture du trafic dans Burp Suite

Après application des différents contournements SSL et configuration du proxy, le trafic émis par l'émulateur a été analysé dans Burp Suite Community Edition v2024.5.5.

**Résultats observés dans HTTP History :**

| # | Hôte | Méthode | URL | Statut | IP |
|---|---|---|---|---|---|
| 1 | `http://connectivitycheck.gstatic.com` | GET | `/generate_204` | — | `172.217.18.99` |
| 2 | `http://play.googleapis.com` | GET | `/generate_204` | — | `216.239.38.22` |

> 📷 *Capture 9 — Burp Suite HTTP History montrant les requêtes de vérification de connectivité*

⚠️ **Analyse :** Seules les requêtes de vérification de connectivité Android (`/generate_204`) apparaissent en HTTP. L'absence de trafic HTTPS applicatif s'explique par plusieurs facteurs potentiels :

- Le proxy système n'est peut-être pas encore correctement acheminé vers Burp Suite
- Depuis Android 7 (Nougat), les certificats CA installés en espace utilisateur ne sont plus reconnus par défaut par les applications ; le certificat Burp doit être intégré au magasin système
- L'application fait possiblement usage du Certificate Transparency ou de mécanismes de sécurité complémentaires

---

## Bilan et résultats

| Manipulation | Application | Technique employée | Résultat |
|---|---|---|---|
| Script universel | UnCrackable1 | `sslpin_bypass_universal.js` | ✅ Chargement réussi |
| Script universel | InsecureBankV2 | Patch de `SSLContext.init` | ✅ Contournement SSL actif |
| Script OkHttp | InsecureBankV2 | Hook OkHttp personnalisé | ❌ Bibliothèque absente |
| Hook TrustManager | InsecureBankV2 | Intercept `getTrustManagers()` | ✅ Contournement global actif |
| frida-trace | InsecureBankV2 | Traçage de `libcrypto.so` | ✅ 805 fonctions instrumentées |
| Burp interception | InsecureBankV2 | Proxy HTTP sur port 8080 | ⚠️ HTTP uniquement capturé |

---

## Notions fondamentales

### SSL Pinning — Définition et mécanisme

Le Certificate Pinning (ou SSL Pinning) est une contre-mesure de sécurité consistant à associer une application mobile à un certificat TLS précis ou à une empreinte de clé publique spécifique. L'application rejette toute connexion dont le certificat présenté ne correspond pas à la valeur enregistrée en dur dans son code source.

**Vecteurs de contournement explorés dans cet atelier :**

```
1. SSLContext.init()           → Neutralisation de la validation au niveau Java SSL
2. TrustManagerFactory         → Substitution du gestionnaire de confiance
3. OkHttp CertificatePinner    → Désactivation de l'épinglage OkHttp (non applicable ici)
4. Hooks natifs libcrypto.so   → Instrumentation au niveau de la couche OpenSSL
```

### Frida — Instrumentation dynamique

Frida est un framework d'instrumentation dynamique permettant d'injecter du code JavaScript dans des processus natifs sur Android, iOS, Windows, Linux et macOS.

**Syntaxe de la commande Frida utilisée dans cet atelier :**

```
frida CLI
  └── -U          : connexion via USB/ADB
  └── -f <pkg>    : spawn (démarrage) de l'application cible
  └── -l <script> : injection du script JS au démarrage du processus
```

---

## Obstacles rencontrés et résolutions

### Problème 1 — OkHttp introuvable

**Symptôme :** `[-] OkHttp non trouvé ou configuration différente.`

**Cause :** InsecureBankV2 utilise `HttpsURLConnection` (API Java standard) plutôt qu'OkHttp comme couche réseau.

**Solution :** Basculer vers le script universel ciblant `SSLContext.init` ou `TrustManagerFactory`.

---

### Problème 2 — Échec du handshake WebSocket dans frida-trace

**Symptôme :** `opening handshake failed` lors de l'exécution de frida-trace.

**Cause :** Conflit sur le port WebSocket local ou blocage réseau entre frida-server et l'hôte.

**Solution :** Ignorer l'interface Web UI et se fier exclusivement aux logs CLI. Vérifier qu'aucune règle de pare-feu ne bloque le port `52910`.

---

### Problème 3 — Burp ne capture que du HTTP

**Symptôme :** Seules les requêtes `/generate_204` s'affichent dans l'historique HTTP de Burp.

**Cause :** Depuis Android 7 (API 24), les certificats CA ajoutés par l'utilisateur ne sont plus reconnus par défaut pour les connexions réseau des applications. Le certificat Burp doit être importé dans le magasin système.

**Procédure de résolution :**

```bash
# Convertir le certificat Burp au format PEM
openssl x509 -inform DER -in burp.der -out burp.pem

# Générer le hash du sujet du certificat (format Android)
CERT_HASH=$(openssl x509 -inform PEM -subject_hash_old -in burp.pem | head -1)
mv burp.pem ${CERT_HASH}.0

# Installer dans le magasin système (root requis)
adb root
adb remount
adb push ${CERT_HASH}.0 /system/etc/security/cacerts/
adb shell chmod 644 /system/etc/security/cacerts/${CERT_HASH}.0
adb reboot
```

---

### Problème 4 — Message "Window too small" dans le terminal Frida

**Symptôme :** Affichage répété du message `Window too small...`

**Cause :** La fenêtre PowerShell est trop étroite pour le rendu de l'interface interactive (REPL) de Frida.

**Solution :** Agrandir la fenêtre du terminal ou utiliser Windows Terminal pour un affichage correct.

---

## Recommandations pour la production

Les vulnérabilités observées en environnement de laboratoire permettent de formuler les préconisations suivantes pour renforcer la sécurité d'une application Android en production :

1. **Mettre en place un SSL Pinning multicouche** via `network_security_config.xml` (Android Network Security Config) combiné à un épinglage programmatique au sein du code applicatif.

2. **Utiliser OkHttp avec `CertificatePinner`** pour associer l'empreinte SHA-256 de la clé publique du serveur :

```kotlin
val certificatePinner = CertificatePinner.Builder()
    .add("api.exemple.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    .build()
```

3. **Détecter la présence de Frida à l'exécution** via des vérifications anti-falsification : détection du port d'écoute Frida (`27042`), contrôle de l'intégrité des processus en mémoire.

4. **Activer le Certificate Transparency** pour consolider la chaîne de confiance PKI et détecter les certificats frauduleux.

5. **Ne pas persister de données sensibles en clair** dans les `SharedPreferences`, bases SQLite ou fichiers locaux non chiffrés.

6. **Implémenter une détection de root** pour bloquer ou dégrader l'exécution de l'application sur des appareils rootés, où le contournement des protections devient trivial.

---

## Bibliographie

| Ressource | URL |
|---|---|
| OWASP MSTG | https://owasp.org/www-project-mobile-security-testing-guide/ |
| Documentation officielle Frida | https://frida.re/docs/home/ |
| InsecureBankV2 | https://github.com/dineshshetty/Android-InsecureBankv2 |
| OWASP UnCrackable Apps | https://github.com/OWASP/owasp-mstg/tree/master/Crackmes |
| Android Network Security Config | https://developer.android.com/training/articles/security-config |
| Burp Suite — Tests mobiles | https://portswigger.net/burp/documentation/desktop/mobile |
| sslpin_bypass_universal.js | https://github.com/httptoolkit/frida-android-unpinning |

---

## Récapitulatif des captures d'écran

| Capture | Description |
|---|---|
| Capture 1 | Frida 17.9.1 — Injection réussie sur OWASP UnCrackable1 |
| Capture 2 | Script universel chargé sur InsecureBankV2 |
| Capture 3 | Confirmation du patch SSLContext.init sur InsecureBankV2 |
| Capture 4 | Script bypass OkHttp — bibliothèque introuvable |
| Capture 5 | Émulateur — Configuration IP/Port dans l'interface FilePref |
| Capture 6 | Console Frida — Hook TrustManagerFactory.getTrustManagers() actif |
| Capture 7 | frida-trace — 805 fonctions de libcrypto.so instrumentées |
| Capture 8 | Burp Suite — Historique HTTP avec trafic Android capturé |

---

> ⚠️ **Avertissement légal :** Cet atelier a été conduit dans un environnement isolé à des fins exclusivement pédagogiques. L'utilisation de ces techniques sur des applications tierces sans autorisation préalable et explicite est une infraction pénale.

**Date de réalisation :** Juin 2026  
**Module :** Sécurité des Applications Mobiles Android
