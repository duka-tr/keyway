[English](README.md) · **Türkçe**

<p align="center">
  <img src="branding/default/icon.svg" alt="KeyWay logosu" width="96" height="96">
</p>

<h1 align="center">KeyWay</h1>

**Windows için hızlı ve şifreli parola kasası: tek kısayolla öndeki pencerenin giriş bilgisini bulur ve sizin yerinize
yazar. Hesap yok, telemetri yok.**

Tek bir kısayol KeyWay'i her yerden açar. Öndeki pencereye ait kayıt en üstte gelir; Enter'a bastığınızda giriş
bilgileriniz o pencereye yazılır. Her gün birçok sisteme giriş yapanlar için, tek başına ya da paylaşımlı kasalarla ekip
olarak kullanılır.

**İndirin:** [Microsoft Store](https://apps.microsoft.com/detail/9nq839hbsm7l) · **Web sitesi:** [duka.tr/keyway](https://duka.tr/keyway/) · **Gizlilik:** [politika](https://duka.tr/keyway/privacy/)

[![CI](https://github.com/duka-tr/keyway/actions/workflows/ci.yml/badge.svg)](https://github.com/duka-tr/keyway/actions/workflows/ci.yml)

<p align="center">
  <img src="docs/images/panel.png" width="330" alt="KeyWay paneli: önce öndeki pencerenin kaydı, sonra klasörlere göre bütün kayıtlar">
  &nbsp;&nbsp;
  <img src="docs/images/sign-in.png" width="285" alt="KeyWay giriş penceresi">
</p>

## Özellikler

- **Hızlı erişim paneli** — genel bir kısayol (varsayılan `Ctrl+Alt+K`) paneli her yerden açar; panel her zaman üstte
  durur, ekran görüntüsünde ve ekran paylaşımında görünmez.
- **Pencere eşleştirme** — program ve başlık kurallarıyla öndeki pencereye bağlanan kayıtlar en üstte gelir; SAP GUI
  pencereleri başlığından tanınır.
- **Otomatik doldurma** — kullanıcı adı, Tab, parola ve Enter geldiğiniz pencereye yazılır; parolayı ikinci sayfada
  soran girişler için iki adımda da yazılabilir.
- **Kendini temizleyen pano** — kopyalanan değerler pano geçmişine düşmez ve bir süre sonra silinir.
- **Şifreli yerel kasa** — adlar dahil her kayıt, ana parolanızdan türetilen anahtarlarla şifrelenir (Argon2id,
  XChaCha20-Poly1305).
- **Kurtarma ve kilit açma** — kurtarma anahtarı, Windows Hello ile açma; boşta kalınca, Windows kilitlenince ve uykudan
  önce kendiliğinden kilitlenme.
- **Ekipler için paylaşımlı kasalar** — bir KeyWay sunucusunda uçtan uca şifreli; roller, klasör erişimi, tek
  kullanımlık davet kodları ve biri ayrılınca anahtarların yenilenmesi.
- **Parola oluşturucu** — parola, PIN ve anahtarlar bilgisayarınızda üretilir; siz kaydetmedikçe hiçbir yerde saklanmaz.
- **Kendi düzeniniz** — klasörler, ek alanlar, parolası hiç saklanmayan kayıtlar, şifreli paylaşım paketleri ve CSV'den
  içe aktarma.
- **İki dil** — Türkçe ve İngilizce arayüz.

## Gizlilik

KeyWay tamamen bilgisayarınızda çalışır. Kasanızı, kişisel verilerinizi ya da kullanım verisini toplamaz, göndermez.
Hesap yok, reklam yok, telemetri yok.

KeyWay internete yalnızca paylaşımlı kasalar için ve yalnızca sizin eklediğiniz sunuculara bağlanır. Kendi güncelleme
denetimi yoktur: güncellemeleri Microsoft Store kurar.

Paylaşımlı kasalar isteğe bağlıdır. İçerikleri uçtan uca şifrelidir; sunucu bu içerikleri okuyamaz. Sunucunun neleri
sakladığı gizlilik politikasında yazar: [duka.tr/keyway/privacy](https://duka.tr/keyway/privacy/).

## Kurulum

KeyWay'i [Microsoft Store](https://apps.microsoft.com/detail/9nq839hbsm7l)'dan kurun (Windows 10 sürüm 2004 ve sonrası,
Windows 11; x64). Güncellemeleri Store yapar. Kasa `%APPDATA%\KeyWay` klasöründe durur; uygulamayı kaldırdığınızda
silinmez.

Paylaşımlı kasalar için bir KeyWay sunucusu gerekir. Sunucu ayrı bir üründür ve açık kaynak değildir; kullanmak için
[support@duka.tr](mailto:support@duka.tr) adresine yazın. Geri kalan her şey sunucu olmadan çalışır.

## Nasıl çalışır

- **Sıfır bilgi** — adlar, kayıtlar ve anahtarlar bilgisayarınızda şifrelenir; okunabilir hiçbir şey dışarı çıkmaz
  ([kasa biçimi](docs/spec/vault-format.md), [ADR 0004](docs/adr/0004-cryptography-and-key-hierarchy.md)).
- **Kötü niyetli sunucuya karşı** — tasarım, sunucunun ve çıkarılmış üyelerin kötü niyetli olabileceğini varsayar: her
  cihazın doğruladığı imzalı bir üyelik günlüğü, klasör başına anahtarlar ve kasaya bağlı davet kodları
  ([tasarım](docs/design/team-sync.md), [tehdit modeli](docs/security/threat-model.md)).
- **Denetlendi** — üç doğrulama turu olan ve her bulgu için bir regresyon testi eklenen iç güvenlik denetimi:
  [denetim 2026-11](docs/security/audits/2026-11/README.md). Denetim proje içinde yapıldı, bağımsız bir üçüncü taraf
  tarafından değil.
- **Her değişiklikte test** — biçim, `clippy -D warnings`, birim, özellik, golden dosya ve smoke testleri, yerelleştirme
  denetimleri, `cargo audit`, `cargo deny` (lisanslar) ve kriptografi ile protokol test vektörlerinin bağımsız bir
  Python uygulamasıyla denetimi. Gerçek sunucuya ihtiyaç duyan testler sunucunun kendi reposunda çalışır
  ([test politikası](docs/testing.md)).
- **Uygulama ve sunucu** aynı protokol sürümünü konuştuklarında birlikte çalışır
  ([sürümler](docs/release/versions.md)).

## Derleme

Gereksinimler, komutlar ve geliştirme ayarları için İngilizce README'deki [Building](README.md#building) bölümüne
bakın. Kısaca: `cargo xtask ci` bütün denetimleri çalıştırır, `cargo xtask msix` Store paketini üretir.

## Proje yapısı

Klasörlerin açıklaması İngilizce README'deki [Project structure](README.md#project-structure) bölümündedir.

## Belgeler

- [Vizyon](docs/vision.md) · [Yol haritası](docs/roadmap.md) · [Mimari kararlar](docs/adr/README.md)
- [Kasa biçimi](docs/spec/vault-format.md) · [Paylaşımlı kasa tasarımı](docs/design/team-sync.md)
- [Tehdit modeli](docs/security/threat-model.md) · [Güvenlik denetimleri](docs/security/audits/2026-11/README.md)
- [Test politikası](docs/testing.md) · [Yerelleştirme](docs/i18n.md) · [Marka](docs/branding.md)
- [Değişiklik günlüğü](CHANGELOG.md) · [Sürümler](docs/release/versions.md) · [Microsoft Store](docs/release/store.md)

Belgeler İngilizcedir.

## Destek ve iletişim

- Sorunları ve fikirleri [Issues](https://github.com/duka-tr/keyway/issues) bölümüne yazın.
- İletişim: [support@duka.tr](mailto:support@duka.tr) · Web sitesi: [duka.tr](https://duka.tr)

## Katkıda bulunma

Çeviriler dahil pull request'lere açığız. Önce duka.tr
[katkı rehberini](https://github.com/duka-tr/.github/blob/main/CONTRIBUTING.md) okuyun; güvenlik sorunlarını
[güvenlik politikasında](SECURITY.md) anlatıldığı gibi gizli olarak bildirin.

Bu projeye özel:

- [CONTRIBUTING.md](CONTRIBUTING.md) ve [test politikası](docs/testing.md): `cargo xtask ci` yeşil olmalı.
- Her özelliğin `smoke/registry.toml` içinde kayıtlı smoke testleri, her hata düzeltmesinin bir regresyon testi olur.
- Kullanıcının gördüğü metinler Fluent dosyalarında, İngilizce ve Türkçe olarak durur.
- Protokol ve eşitleme istemcisindeki değişiklikler sürümden önce sunucuya karşı da test edilir.

## Lisans

Copyright 2026 duka.tr. KeyWay, [Apache Lisansı 2.0](LICENSE) ile lisanslanmıştır.
KeyWay adı ve logosu lisansın kapsamında değildir; bkz. [NOTICE](NOTICE) ve [TRADEMARKS.md](TRADEMARKS.md).
