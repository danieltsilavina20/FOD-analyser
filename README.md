# FOD Analyzer

Application Android native (**Kotlin / Jetpack Compose / Material 3**) dédiée au diagnostic passif, exhaustif et **100 % hors-ligne** du mécanisme **FOD (Fingerprint On Display / UDFPS)** sur appareil rooté.

## Fonctionnement

1. **Collecte statique en lecture seule (`su`)** :
   - Propriétés système (`getprop`) & détection Stock vs GSI/Treble/VNDK
   - Configuration UDFPS, géométrie du capteur (`dumpsys fingerprint`, `dumpsys biometric`, `cmd overlay dump`)
   - HAL HIDL/AIDL (`lshal`, `service list`), manifestes VINTF, processus actifs (`ps -AZ`)
   - **Audit binaire ELF32/ELF64 intégré** : extraction `DT_NEEDED`, `SONAME`, `RUNPATH` et détection des bibliothèques `.so` manquantes ou incompatibilités de partition sans outil externe
   - APK, overlays RRO, XML, fichiers `init*.rc`, permissions & refus SELinux (`avc: denied`)
   - Display HAL, SurfaceFlinger, nœuds sysfs HBM / FOD / backlight / DRM, Power, AOD & Doze
2. **Capture dynamique pendant un enrôlement réel** :
   - Un popup invite à lancer l'enregistrement d'empreinte système.
   - Pendant la tentative réelle (succès ou échec), capture asynchrone de `logcat -b all`, `getevent -lt` (tactile), delta `dmesg` et polling des nœuds sysfs HBM/luminosité.
3. **Moteur causal à 7 étages & Export JSON** :
   - Identifie automatiquement le **premier point de rupture**, sépare **faits vérifiés**, **hypothèses classées** et **informations inaccessibles**, et propose des pistes de correctifs **GSI minimaux sans modification du vendor ni du boot**.
   - Exporte exactement deux fichiers JSON versionnés (`1.0.0`) dans `/sdcard/FODANALYSER/` :
     - `fod_system_analysis.json`
     - `fod_diagnostic_report.json`

## Compilation & CI GitHub Actions

Le dépôt inclut le workflow `.github/workflows/android-ci.yml` qui exécute automatiquement les tests et compile l'APK Debug :

```bash
./gradlew testDebugUnitTest assembleDebug
```
