# LAB-19 

**Auteur :** Mohamed Amine Znady  
**Filière :** Cycle Ingénieur — CIR (Systèmes d'Information Distribués), EMSI Marrakech  
**Module :** Sécurité Mobile & Exploitation Android  

---

## Objectif du lab

Dans ce lab, on s'attaque à une application Android appelée **Snake.apk**. À première vue, c'est une appli ordinaire — mais sous le capot, elle cache plusieurs mécanismes de protection et une vulnérabilité de **désérialisation YAML** exploitable.

Le scénario complet se déroule en plusieurs actes :
1. Contourner la détection de root en patchant le bytecode Smali
2. Créer un payload YAML malveillant
3. Le pousser sur l'émulateur
4. Déclencher la désérialisation via un Intent
5. Récupérer le flag dans les logs Android

---

## Environnement et outils

| Outil | Rôle |
|---|---|
| **ADB** | Communication avec l'émulateur Android |
| **Jadx-GUI** | Lecture du code Java décompilé de l'APK |
| **apktool** | Décompilation et recompilation de l'APK |
| **uber-apk-signer** | Signature de l'APK patché |
| **VS Code** | Édition des fichiers Smali |
| **Android Emulator** | Environnement d'exécution |
| **PowerShell + logcat** | Interception des logs / récupération du flag |

---

## Étape 1 — Analyse statique avec Jadx-GUI

Ouverture de `Snake.apk` dans Jadx-GUI pour lire le code Java décompilé. Le package principal est `com.pwnsec.snake`, et deux classes méritent toute l'attention : **MainActivity** et **BigBoss**.

Dans `MainActivity`, on repère immédiatement le chargement d'une bibliothèque native :

```java
System.loadLibrary("snake");
```

Et une série de méthodes de détection root :

```java
checkForDangerousBinaries()
checkForRootManagementApps()
checkForRootShell()
checkForWritableSystem()
isDeviceRooted()
```

---

## Étape 2 — Identification du problème : détection root

La méthode `isDeviceRooted()` agrège toutes les vérifications. Si l'une d'elles retourne `true`, l'application se ferme immédiatement dans `onCreate()` :

```java
public static boolean isDeviceRooted(Context context) {
    return checkForDangerousBinaries()
        || checkForRootManagementApps(context)
        || checkForWritableSystem()
        || checkForRootShell();
}
```

```java
if (isDeviceRooted(getApplicationContext())) {
    Log.w("Rooted", "Root detected! Exiting application.");
    finish();
    System.exit(0);
}
```

L'émulateur étant rooté, l'appli refuse de démarrer → il faut neutraliser cette protection.

---

## Étape 3 — Décompilation avec apktool

Extraction du bytecode Smali :

```bash
java -jar apktool.jar d Snake.apk -o snake_smali
```

apktool génère le dossier `snake_smali/` avec tout le code Smali et les ressources de l'application.

---

## Étape 4 — Lecture du code Smali original

Dans VS Code, on ouvre `snake_smali/` et on localise la méthode `isDeviceRooted`. Le code Smali enchaîne tous les appels de vérification :

```smali
.method public static isDeviceRooted(Landroid/content/Context;)Z
    .locals 1
    ...
```

---

## Étape 5 — Patch de la détection root

On remplace tout le corps de `isDeviceRooted()` par un retour direct à `false`. En Smali, `0x0` représente `false` pour un booléen :

```smali
.method public static isDeviceRooted(Landroid/content/Context;)Z
    .locals 1
    const/4 v0, 0x0
    return v0
.end method
```

Deux lignes suffisent — la méthode retourne désormais toujours `false`.

---

## Étape 6 — Recompilation de l'APK modifié

```bash
java -jar apktool.jar b snake_smali -o snake_patched_unsigned.apk
```

apktool recompile le Smali en `.dex` et reconstruit l'APK. Le résultat est un APK non signé.

---

## Étape 7 — Signature et installation de l'APK patché

Android exige une signature valide. On utilise **uber-apk-signer** qui aligne et signe automatiquement avec un certificat de debug.

Désinstallation de l'ancienne version :

```bash
adb uninstall com.pwnsec.snake
```

Installation de l'APK patché et signé :

```bash
adb install snake_patched_unsigned-aligned-debugSigned.apk
```

Résultat attendu :
```
Performing Streamed Install
Success
```

---

## Étape 8 — Permission de lecture du stockage

L'application lit un fichier YAML depuis le stockage externe :

```bash
adb shell pm grant com.pwnsec.snake android.permission.READ_EXTERNAL_STORAGE
```

---

## Étape 9 — Analyse de la classe BigBoss

Dans Jadx, la classe `BigBoss` charge la bibliothèque native `snake` et expose un constructeur attendant une chaîne précise :

```java
public BigBoss(String str)
```

Si la chaîne vaut exactement **`Snaaaaaaaaaaaaaake`**, elle appelle la fonction native `stringFromJNI(str)`, convertit le résultat hexadécimal en ASCII avec `hexToAscii()`, et écrit le flag dans les logs :

```java
Log.d("BigBoss: ", hexToAscii(strStringFromJNI));
```

---

## Étape 10 — Création du payload YAML

Fichier `Skull_Face.yml` :

```yaml
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
```

La syntaxe `!!` de SnakeYAML instancie directement une classe Java lors de la désérialisation → instanciation de `BigBoss` → appel natif → flag dans les logs.

---

## Étape 11 — Push du payload sur l'émulateur

L'application cherche le fichier dans `/sdcard/snake/` :

```bash
adb shell mkdir -p /sdcard/snake
adb push Skull_Face.yml /sdcard/snake/Skull_Face.yml
adb shell ls -l /sdcard/snake/
```

---

## Étape 12 — Déclenchement via Intent

```bash
adb shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss
```

L'application démarre et affiche à l'écran :
```
Here's to you Boss
1932-1995
```

---

## Étape 13 — Récupération du flag avec logcat

Le flag est écrit dans les logs Android sous le tag `BigBoss` :

```powershell
adb logcat | Select-String -Pattern "PWNSEC"
```

Ou :

```powershell
adb logcat | Select-String -Pattern "BigBoss"
```

Le flag apparaît au format **`PWNSEC{...}`**.

---

## Résumé de l'exploitation

```
Snake.apk
   │
   ├─ [Étape 1-2]  Analyse Jadx → détection root identifiée
   ├─ [Étape 3-5]  apktool → patch Smali (isDeviceRooted = false)
   ├─ [Étape 6-7]  Recompile + signe + installe l'APK patché
   ├─ [Étape 9-10] Analyse BigBoss → payload YAML SnakeYAML
   ├─ [Étape 11]   Push Skull_Face.yml sur /sdcard/snake/
   ├─ [Étape 12]   Intent SNAKE=BigBoss → désérialisation déclenchée
   └─ [Étape 13]   logcat → PWNSEC{flag}
```

---

*Mohamed Amine Znady — EMSI Marrakech, 2024-2025*
