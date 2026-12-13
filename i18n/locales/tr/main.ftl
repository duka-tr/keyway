# Keyway — Türkçe.
# Marka terimleri (-product-name, -product-tagline, -vendor-name) çalışma anında marka
# paketinden gelir. Marka adını asla doğrudan yazmayın ve terimlere ek getirmeyin
# (ör. "{ -product-name }'e" yanlış); cümleyi terim tek başına kalacak şekilde kurun.

## CLI: yardım ekranı

cli-description = Çalıştığınız her sistem için kimlik bilgileri, girişler ve bağlantılar.
cli-usage-heading = Kullanım
cli-commands-heading = Komutlar
cli-options-heading = Seçenekler
cli-help-flag = Yardımı göster
cli-version-flag = Sürümü göster
cli-lang-flag = Arayüz dili, örneğin en veya tr
cli-lang-value = DİL
cli-usage-options-placeholder = SEÇENEKLER
cli-usage-command-placeholder = KOMUT
cli-about-command = Ürün bilgilerini göster
cli-version-command = Sürümü göster

## CLI: `kw about` ve `kw version`

cli-version-line = { -product-name } { $version }
cli-about-tagline = { -product-tagline }
cli-about-version = Sürüm { $version }
cli-about-vendor = Yayıncı: { -vendor-name }
# Türkçede sayıdan sonra isim çoğul olmaz; yine de seçici yapısı korunur.
cli-about-languages = { $count ->
   *[other] { $count } arayüz dili mevcut
}

## CLI: hatalar

cli-error-unknown-command = Bilinmeyen komut: { $command }
cli-error-invalid-arguments = Geçersiz argümanlar. Kullanımı görmek için `kw --help` komutunu çalıştırın.
cli-error-unknown-locale = Desteklenmeyen arayüz dili: { $locale }. İngilizce kullanılıyor.

## Masaüstü: sistem tepsisi menüsü

tray-open = Paneli aç
tray-lock = Kasayı kilitle
tray-quit = Çıkış

## Masaüstü: dosya pencereleri

dialog-filter-package = { -product-name } paylaşım paketi
dialog-filter-csv = CSV (Excel)
dialog-filter-all = Desteklenen dosyalar
