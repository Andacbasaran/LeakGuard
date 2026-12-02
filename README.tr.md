<div align="center">

<img src="assets/logo.svg" alt="LeakGuard Logo" width="96" height="96" />

# 🛡️ LeakGuard v1.0 — Ultra Hızlı, %100 Çevrimdışı Rust Sır &amp; PII Tarayıcı

**🇹🇷 Türkçe (Aktif)** · **🇬🇧 [English README](README.md)** · **[💻 Uyumluluk Matrisi](COMPATIBILITY.md)** · **[🛡️ Güvenlik](SECURITY.md)** · **[📜 Değişiklik Günlüğü](CHANGELOG.md)**

**Git repolarında, stage edilmiş commit'lerde ve yerel kod tabanlarında sızdırılmış API anahtarlarını, private key'leri, veritabanı URI'lerini ve algoritmik olarak doğrulanmış PII verilerini milisaniyeler içinde yakalayın — saf Rust, `rayon` paralel işleme ve `ignore` ile.**

[![Resmi Web Sitesi](https://img.shields.io/badge/🌐_Resmi_Web_Sitesi-leakguard.andacbasaran.com-F97316?style=for-the-badge)](https://leakguard.andacbasaran.com)
[![Windows İndir](https://img.shields.io/badge/⬇️_Windows_x64-LeakGuard.exe_(v1.0.0)-2563EB?style=for-the-badge&logo=windows&logoColor=white)](https://leakguard.andacbasaran.com/downloads/LeakGuard.exe)
[![macOS İndir](https://img.shields.io/badge/⬇️_macOS_Apple_Silicon-LeakGuard--macOS.tar.gz_(v1.0.0)-18181B?style=for-the-badge&logo=apple&logoColor=white)](https://leakguard.andacbasaran.com/downloads/LeakGuard-macOS-arm64.tar.gz)
[![Linux İndir](https://img.shields.io/badge/⬇️_Linux_x86__64-LeakGuard--Linux.tar.gz_(v1.0.0)-E95420?style=for-the-badge&logo=linux&logoColor=white)](https://leakguard.andacbasaran.com/downloads/LeakGuard-Linux-x86_64.tar.gz)

</div>

---

## ✨ Öne Çıkan Özellikler

- **⚡ Çok Çekirdekli Paralel Tarama (`rayon` + `ignore`):** `.gitignore` kurallarına otomatik uyar, ikili (binary) dosyaları atlar ve 1.100+ dosyayı ~223 ms içinde tarar.
- **✅ Algoritmik Checksum & Shannon Entropisi:** Yanlış pozitifleri önlemek için **Luhn** (kredi kartı), **ISO 13616 MOD-97** (IBAN), **T.C. Kimlik No (TCKN)** ve **Vergi Kimlik No (VKN)** doğrulaması yapar; genel gizli atamalar için Shannon entropisi hesaplar.
- **🪝 Yerleşik Git Pre-Commit & Staged Diff Modu:** `leakguard staged` ile yalnızca `git diff --cached` satırlarını tarar; `leakguard hook install` ile tek komutta Git pre-commit koruması kurar.
- **📊 Pretty, JSON ve SARIF 2.1.0 Çıktısı:** Terminalde renkli ve varsayılan olarak maskelenmiş özet, script'ler için JSON ve GitHub Code Scanning için native SARIF 2.1.0 raporu üretir.
- **🔒 %100 Çevrimdışı & Tek Binary:** Sıfır telemetri, sıfır dış ağ isteği, harici çalışma zamanı gereksinimi yok.

## ⚡ Hızlı Kurulum

```bash
# macOS & Linux tek satır kurulum
curl -fsSL https://leakguard.andacbasaran.com/install.sh | sh

# veya Cargo ile kaynaktan derle
cargo install --git https://github.com/Andacbasaran/LeakGuard
```

## 🚀 Temel Kullanım

```bash
# Mevcut klasörü paralel tara
leakguard scan .

# Gizli dosyaları (.env vb.) dahil et ve yalnızca yüksek/kritik bulguları göster
leakguard scan . --hidden --min-severity high

# Yalnızca stage edilmiş Git değişikliklerini tara
leakguard staged

# Git pre-commit kancasını kur
leakguard hook install

# GitHub Code Scanning için SARIF çıktısı üret
leakguard scan . --format sarif > leakguard.sarif

# Örnek .leakguard.toml yapılandırması oluştur
leakguard init
```

## 📄 Lisans

[MIT Lisansı](LICENSE) altında açık kaynak olarak sunulmaktadır. Geliştirici: [Andaç Başaran](https://andacbasaran.com).
