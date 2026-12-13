# Masaüstü hızlı erişim paneli. Marka terimleri marka paketinden gelir; terimlere ek getirmeyin.

## Kurulum

setup-title = Kasanızı oluşturun
setup-intro = Kasanız bir ana parola ile şifrelenir. Bu parola veya kurtarma anahtarınız olmadan kasayı kimse açamaz; { -vendor-name } dahil.
setup-password = Ana parola
setup-confirm = Ana parolayı tekrarlayın
setup-hint = En az { $min } karakter. Uzun bir parola cümlesi en iyisidir.
setup-create = Kasayı oluştur
setup-mismatch = Parolalar eşleşmiyor.
password-too-short = Parola çok kısa: en az { $min } karakter gerekli, şu anda { $count } karakter var.
setup-working = Kasa oluşturuluyor…

## Kurtarma anahtarı

recovery-title = Kurtarma anahtarınız
recovery-intro = Ana parolanızı unutursanız kasanıza dönmenin tek yolu bu anahtardır. Not alın veya yazdırın ve güvenli bir yerde saklayın. Yalnızca bir kez gösterilir.
recovery-print = Yazdır
recovery-copy = Kopyala
recovery-confirm = Kurtarma anahtarımı güvenli bir yere kaydettim
recovery-continue = Devam et

## Kilit açma ve kurtarma

unlock-title = Kasanızın kilidini açın
unlock-password = Ana parola
unlock-submit = Kilidi aç
unlock-working = Kilit açılıyor…
unlock-forgot = Ana parolanızı mı unuttunuz?
recover-title = Kurtarma anahtarıyla kurtarın
recover-key = Kurtarma anahtarı
recover-new-password = Yeni ana parola
recover-submit = Kasayı kurtar
recover-back = Kilit ekranına dön

## Ana panel

panel-search-placeholder = Kayıt, sistem, kullanıcı ara…
panel-search-label = Ara
panel-empty = Henüz kayıt yok. İlk sisteminizi ekleyin.
panel-no-results = Eşleşme yok.
panel-add-entry = Yeni kayıt
panel-lock = Kilitle
panel-shortcut-hint = { $shortcut } bu paneli her yerden açar
panel-keys-hint = Enter: doldur · Esc: kapat
panel-choose-first = Bu pencereyle eşleşen kayıt yok. Önce ok tuşlarıyla veya fareyle bir kayıt seçin, sonra Enter'a basın.
entry-copy-username = Kullanıcı adını kopyala
entry-copy-password = Parolayı kopyala
entry-edit = Düzenle
entry-password-not-stored = Parola saklanmıyor (politika)
folder-edit = Klasörü düzenle
panel-capture-allowed = Ekran paylaşımında görünür

## Geri bildirim

toast-copied = Kopyalandı. { $seconds } sn sonra temizlenecek.
toast-saved = Kaydedildi.
toast-deleted = Silindi.
toast-auto-locked = Hareketsizlik nedeniyle kilitlendi.
toast-locked-screen = Windows kilitlendiği için kilitlendi.
toast-locked-sleep = Bilgisayar uykudan uyandığı için kilitlendi.

## Düzenleyiciler

editor-new-entry = Yeni kayıt
editor-edit-entry = Kaydı düzenle
editor-new-folder = Yeni klasör
editor-edit-folder = Klasörü düzenle
editor-name = Ad
editor-folder = Klasör
editor-folder-none = Klasör yok
editor-password = Parola
editor-password-keep = Mevcut parolayı korumak için boş bırakın
editor-show-password = Parolayı göster
editor-never-store = Parolayı hiç saklama (her seferinde elle girilir)
editor-notes = Notlar
editor-save = Kaydet
editor-cancel = Vazgeç
editor-delete = Sil
editor-confirm-delete = “{ $name }” kalıcı olarak silinecek. Onaylıyor musunuz?
entry-delete-title = Kaydı sil
folder-delete-title = Klasörü sil


## Alanlar

field-username = Kullanıcı adı
field-url = Adres (URL)
field-sid = Sistem kimliği (SID)
field-client = İstemci (client)
field-language = Oturum dili
field-app-server = Uygulama sunucusu
field-instance = Örnek numarası (instance)
field-router = SAP router dizesi
field-vpn-client = VPN istemcisi
field-gateway = Ağ geçidi
field-group = Grup / bölge
field-host = Sunucu
field-port = Port
field-domain = Etki alanı

## Hatalar

error-no-vault = Kasa bulunamadı.
error-vault-exists = Zaten bir kasa var.
error-not-a-vault = Bu dosya bir kasa değil.
error-locked = Kasa kilitli.
error-wrong-password = Ana parola yanlış.
error-invalid-recovery-key = Kurtarma anahtarı geçersiz. Yazım hatası olup olmadığını kontrol edin.
error-wrong-recovery-key = Bu kurtarma anahtarı bu kasaya ait değil.
error-weak-password = Ana parola en az { $min } karakter olmalıdır.
error-weak-share-password = Paylaşım parolası en az { $minShare } karakter olmalıdır.
error-common-password = Bu parola çok kolay tahmin edilir. Yaygın kelimeler, ardışık tuşlar ve sayılar yerine birkaç kelimelik bir cümle kullanın.
error-corrupt = Kasa hasarlı veya uygulama dışında değiştirilmiş.
error-not-found = Bu öğe artık mevcut değil.
error-field-not-found = Bu kayıtta böyle bir değer yok.
error-name-required = Lütfen bir ad girin.
error-policy-violation = Bu kayıt için parola saklanmaması ayarlanmış.
error-invalid-parent = Bu klasör burada kullanılamaz.
error-folder-not-empty = Yalnızca boş klasörler silinebilir.
error-clipboard = Pano meşgul. Lütfen tekrar deneyin.
error-io = Kasa dosyası yazılamadı.
error-internal = Bir şeyler ters gitti.

## Sade kayıtlar: kullanıcı adı, parola, notlar ve kullanıcı tanımlı alanlar

editor-username = Kullanıcı adı
editor-add-field = Alan ekle
editor-field-label = Alan adı
editor-field-value = Değer
editor-field-hidden = Gizli
editor-field-remove = Alanı kaldır
editor-hidden-keep = Değişmedi (değiştirmek için yazın)
entry-details = Ayrıntıları göster
entry-copy-value = { $field } değerini kopyala

## Ayarlar

settings-open = Ayarlar
settings-title = Ayarlar
settings-tab-general = Genel
settings-tab-security = Güvenlik
settings-tab-sharing = Paylaşım
settings-tab-data = Veri
settings-tab-about = Hakkında
settings-number-range = { $min } ile { $max } arasında bir sayı girin.
settings-startup = Windows ile birlikte başlat
settings-startup-hint = Oturum açtığınızda tepsi simgesi olarak, kilitli başlar.
settings-startup-blocked = Windows'ta kapatılmış. Açmak için Windows Ayarları > Uygulamalar > Başlangıç bölümünü kullanın.
settings-lock-title = Otomatik kilit
settings-system-activity = Bilgisayardaki her kullanımı hareket say
settings-system-activity-off = Süre yalnızca { -product-name } içinde bir şey yaptığınızda yeniden başlar.
settings-system-activity-on = Herhangi bir programda klavye ya da fare kullandıkça süre yeniden başlar. Açık kasayla bilgisayarın başından ayrılmayın.
settings-lock-with-windows = Windows kilitlenince kasayı da kilitle
settings-lock-with-windows-hint = Önerilir. Kapalıysa yukarıdaki süre geçerli olur. Bilgisayar uykuya geçerken kasa her zaman kilitlenir.
settings-capture-title = Ekran paylaşımı
settings-capture = Ekran paylaşımında ve ekran görüntülerinde göster
settings-capture-hint = Tanıtım yaparken açın. { -product-name } kapanınca kendiliğinden kapanır. Kurtarma anahtarı hiçbir zaman görünmez.
settings-language = Arayüz dili
settings-language-system = Sistem dili
language-en = English
language-tr = Türkçe
settings-auto-lock = Hareketsizlikte kilitle (dakika, en fazla 240)
settings-clipboard = Kopyalananları temizle (saniye)
settings-tray-hint = Tepsi menüsünün dili yeniden başlatınca değişir.
settings-password-title = Ana parolayı değiştir
settings-password-current = Mevcut ana parola
settings-password-new = Yeni ana parola
settings-password-confirm = Yeni ana parolayı tekrarlayın
settings-password-submit = Parolayı değiştir
toast-password-changed = Ana parola değiştirildi.
settings-password-hint = Parolayı değiştirmek kasayı yeni bir anahtarla yeniden şifreler ve size yeni bir kurtarma anahtarı verir; eski kurtarma anahtarı artık çalışmaz. Windows Hello yeniden açılmalıdır.
recovery-replaced = Ana parolanız değiştirildi ve kasa yeni bir anahtarla yeniden şifrelendi. Yeni kurtarma anahtarınız bu: eskisi artık çalışmaz. Windows Hello kullanıyorduysanız Ayarlar'dan yeniden açın.
settings-version = Sürüm { $version }
settings-about-title = Hakkında
settings-about-developer = Geliştirici
settings-about-website = Web sitesi
settings-about-support = Destek
settings-about-privacy = Gizlilik politikası
settings-about-terms = Kullanım koşulları
settings-about-source = Kaynak kodu
settings-about-licenses = Açık kaynak lisansları
settings-about-licenses-hint = { -product-name } aşağıdaki açık kaynak bileşenleri kullanır. Her biri kendi lisansıyla dağıtılır; lisans metinleri aşağıdadır.
error-invalid-field = Alan adları dolu ve benzersiz olmalıdır (“password” ve “name” ayrılmıştır).
error-invalid-settings = Bir ayar izin verilen aralığın dışında.

## Otomatik yazma (kullanıcı adı ve parolayı doldurma)

entry-autotype = Kullanıcı adı ve parolayı doldur
error-nothing-to-type = Bu kayıtta doldurulacak kullanıcı adı veya parola yok.
error-auto-type-target-lost = Doldurulacak pencere artık etkin değil, hiçbir şey yazılmadı. Giriş formuna tıklayıp paneli yeniden açın.
error-auto-type-blocked = Windows bu pencereye yazmayı engelledi (yönetici olarak çalışıyor olabilir). Değerleri kopyalayarak kullanın.

## Panel kısayolu

settings-hotkey = Paneli açma kısayolu
settings-hotkey-change = Değiştir
settings-hotkey-press = Yeni kısayola basın… (Esc: vazgeç)
settings-hotkey-hint = Ctrl, Alt veya Win tuşunu bir harf, rakam, F tuşu ya da Boşluk ile birlikte kullanın. Ctrl+Alt kısayolları bazı klavyelerde AltGr karakterleriyle çakışabilir (Türkçe Q klavyede Ctrl+Alt+Q @ yazar).
toast-hotkey-saved = Kısayol ayarlandı: { $shortcut }
error-invalid-hotkey = Bu kısayol kullanılamaz. Ctrl, Alt veya Win tuşunu bir harf, rakam, F tuşu ya da Boşluk ile birlikte kullanın.
error-hotkey-unavailable = Bu kısayolu başka bir uygulama kullanıyor. Önceki kısayol geçerli olmaya devam ediyor.

## Dışa ve içe aktarma

transfer-export-title = Dışa aktar: { $name }
transfer-export-all-title = Tüm kasayı dışa aktar
transfer-format = Biçim
transfer-format-package = Şifreli paylaşım paketi (.kwx), önerilen
transfer-format-csv = CSV, şifresiz
transfer-share-password = Paylaşım parolası
transfer-share-confirm = Paylaşım parolasını tekrarlayın
transfer-share-hint = Alıcı paketi bu parolayla açar. Parolayı dosyadan farklı bir kanaldan iletin, örneğin telefonla.
transfer-csv-warning = CSV dosyası şifrelenmez: dosyayı açan herkes içindeki tüm parolaları okuyabilir. Onaylamak için ana parolanızı girin.
transfer-master-password = Ana parola
transfer-package-master-hint = Onaylamak için ana parolanızı girin: paket içindeki tüm parolaları içerir.
transfer-export-submit = Dışa aktar…
transfer-import-title = İçe aktar
transfer-import-choose = Dosya seç…
transfer-import-hint = Paylaşım paketleri (.kwx) ve CSV dosyaları desteklenir. Excel'de “CSV UTF-8” veya “CSV (virgülle ayrılmış)” olarak kaydedin.
transfer-import-target = Hedef klasör
transfer-import-submit = İçe aktar
toast-exported = Dışa aktarıldı.
toast-imported = { $entries } kayıt ve { $folders } klasör içe aktarıldı.
settings-transfer-title = Dışa ve içe aktarma
settings-export-all = Tüm kasayı dışa aktar
settings-import = İçe aktar
error-invalid-import = Dosya okunamadı: geçerli bir paylaşım paketi veya CSV değil.
error-wrong-share-password = Paylaşım parolası yanlış ya da paket değiştirilmiş.

## Windows Hello

unlock-hello = Windows Hello ile aç
unlock-hello-working = Windows Hello bekleniyor…
settings-hello-title = Windows Hello (deneysel)
settings-hello-hint = Parmak izi, yüz tanıma veya PIN ile kilidi açın. Ana parola her zaman çalışmaya devam eder. Etkinleştirirken Windows Hello iki kez sorabilir.
settings-hello-enable = Etkinleştir
settings-hello-disable = Kapat
settings-hello-on = Bu kasada açık.
settings-hello-unavailable = Bu bilgisayarda Windows Hello kurulu değil.
toast-hello-enabled = Windows Hello etkinleştirildi.
toast-hello-disabled = Windows Hello kapatıldı.
error-hello-unavailable = Bu bilgisayarda Windows Hello kurulu değil.
error-hello-cancelled = Windows Hello iptal edildi.
error-hello-not-enabled = Bu kasa için Windows Hello ayarlı değil. Ana parolanızla açıp Ayarlar'dan yeniden etkinleştirin.
error-hello-failed = Windows Hello çalışmadı. Ana parolanızla açın.

## Pencere eşleştirme (ADR 0016)

panel-for-window = Bu pencere için · { $window }
panel-all-entries = Tüm kayıtlar
editor-window-rules = Pencere eşleştirme
editor-window-process = Program (örn. saplogon.exe)
editor-window-title = Pencere başlığı
editor-window-add = Kural ekle
editor-window-remove = Kuralı kaldır
error-invalid-window-rule = Pencere kuralında program ya da başlık dolu olmalı (her biri en fazla 260 karakter, kayıt başına en fazla 20 kural).
editor-window-none = Henüz bir pencereye bağlı değil. Paneli giriş penceresinden açıp “Bu pencereye bağla”yı seçin.
editor-window-link = Bu pencereye bağla
editor-window-advanced = Gelişmiş
editor-window-pattern-hint = Doldurulan her kısım eşleşmelidir. Başlıkta * herhangi bir metin anlamına gelir.
editor-window-sap = SAP · { $sid }
panel-sap-missing = { $sid } için kayıt yok — ekle
editor-folder-new = Yeni klasör…
editor-folder-new-name = Yeni klasörün adı

## Kasayı sıfırlama

settings-reset-title = Kasayı sıfırla
settings-reset-hint = Tüm kayıtları ve klasörleri siler, yeni ve boş bir kasayla baştan başlar. Paylaşımlı kasaların erişim anahtarı da bu kasada durduğu için onlardan ayrılırsınız. Ayarlarınız korunur.
settings-reset-open = Kasayı sıfırla…
settings-reset-warning = Bu kasadaki tüm kayıtlar, klasörler ve parolalar kalıcı olarak silinecek ve Windows Hello kapatılacak. Bu işlem geri alınamaz. Saklamak istediklerinizi önce dışa aktarın.
settings-reset-confirm = Bu kasadaki her şeyin silineceğini anlıyorum.
settings-reset-submit = Her şeyi sil
settings-reset-shared-title = Paylaşımlı kasalar
settings-reset-shared-delete = Tek üyesi sizsiniz: sunucudan da silinecek.
settings-reset-shared-leave = Kasadan ayrılacaksınız; diğer üyeler kullanmaya devam eder.
settings-reset-shared-blocked = Tek yöneticisi sizsiniz. Önce başka bir üyeyi yönetici yapın ya da kasayı herkes için silin.
settings-reset-offline = Sunucuya ulaşılamadı. Yine de sıfırlarsanız paylaşımlı kasa sunucuda kalır ve ona bir daha erişemezsiniz.
settings-reset-force = Yine de sıfırla

## Otomatik doldurma biçimleri

editor-autotype = Otomatik doldurma
editor-autotype-standard = Kullanıcı adı, Tab, parola, Enter
editor-autotype-two-step = İki adım: kullanıcı adı, Enter, sonra parola (Microsoft, Google)
editor-autotype-password-only = Yalnızca parola ve Enter

## Tümünü aç / kapat, yeniden içe aktarma

panel-expand-all = Tüm klasörleri aç
panel-collapse-all = Tüm klasörleri kapat
toast-imported-updated = { $entries } yeni kayıt ve { $folders } yeni klasör eklendi, mevcut { $updated } öğe güncellendi.

## Paylaşımlı kasalar: hatalar

error-sync-offline = Sunucuya ulaşılamıyor. Bu bilgisayardaki kopya çalışmaya devam ediyor; değişiklikler için bağlantı gerekiyor.
error-sync-removed = Bu paylaşımlı kasanın artık üyesi değilsiniz. Bu bilgisayardaki kopyası silindi.
error-sync-access-lost = Sunucu bu paylaşımlı kasaya artık erişiminiz olmadığını söylüyor, ancak imzalı bir kanıt göndermedi. Bu bilgisayardaki kopya korunuyor. Kasanın bir yöneticisine danışın.
error-item-ambiguous = Bu kayıt aynı kimlikle birden fazla paylaşımlı kasada bulunuyor; bu yüzden { -product-name } onu kullanmıyor. Kasaların yöneticilerinden kontrol etmelerini isteyin.
error-sync-forbidden = Bu paylaşımlı kasadaki rolünüz buna izin vermiyor.
error-invite-unusable = Bu davet kodu kullanılmış, iptal edilmiş ya da süresi dolmuş. Yeni bir kod isteyin.
error-invalid-code = Bu kod geçerli değil. Yazma hatası olup olmadığını kontrol edin.
error-device-code-unusable = Bu cihaz kodu kullanılmış ya da 15 dakikalık süresi dolmuş. Diğer bilgisayarınızda yeni bir kod gösterin.
error-other-identity = Bu bilgisayar, yukarıdaki paylaşımlı kasalara başka bir kişi olarak bağlı; kod kullanılmadı, hâlâ geçerli. Bu bilgisayarı eklemek için önce bu kasalardan ayrılın. İçlerindeki kayıtları kaybetmemek için önce diğer bilgisayarınızdaki kimliğinizi bu kasalara davet edin.
error-device-limit = Bu kasanın kuruluşu kişi başına daha fazla bilgisayara izin vermiyor. Sunucu sahibinden kullanmadığınız bir bilgisayarı kaldırmasını ya da sınırı artırmasını isteyin.
error-creation-token = Bu sunucuda kasa oluşturmak için oluşturma anahtarı gerekiyor (sunucu sahibine sorun).
error-account-suspended = Sunucunun sahibi bu kasanın hesabını duraklatmış. Bu bilgisayardaki kopya çalışmaya devam ediyor; değişiklikler eşitlenmiyor.
error-account-expired = Bu kasanın sunucudaki aboneliği sona ermiş. Bu bilgisayardaki kopya çalışmaya devam ediyor; değişiklikler eşitlenmiyor.
error-sync-conflict = Bu kaydı bu arada başka biri değiştirdi. Şimdi onun sürümü gösteriliyor: değişikliğinizi yeniden yapıp kaydedin.
error-key-missing = Paylaşımlı kasanın bu bölümünün anahtarı henüz gelmedi. Biraz sonra yeniden deneyin.
error-incompatible-server = Sunucu { -product-name } uygulamasının farklı bir sürümünü çalıştırıyor. Uygulamayı ya da sunucuyu güncelleyin.
error-sync-failed = Sunucu değişikliği reddetti ya da güvenlik kontrollerinden geçmeyen veri gönderdi.
error-reset-blocked = Tek yöneticisi olduğunuz, başka üyeleri de olan bir paylaşımlı kasa var. Önce başka bir üyeyi yönetici yapın ya da kasayı silin.

## Paylaşımlı kasalar (ADR 0017)

vault-tabs = Kasalar
vault-all = Tümü
vault-personal = Kişisel
editor-vault = Kasa
role-viewer = Görüntüleyici
role-editor = Düzenleyici
role-organiser = Yapılandırıcı
role-admin = Yönetici
role-viewer-hint = Gördüğü klasörlerdeki kayıtları doldurabilir ve kopyalayabilir.
role-editor-hint = Görüntüleyici yetkilerine ek olarak kayıt ve alt klasör ekleyebilir, değiştirebilir, silebilir.
role-organiser-hint = Düzenleyici yetkilerine ek olarak ana klasör oluşturabilir, adını değiştirebilir, silebilir. Bütün klasörleri görür.
role-admin-hint = Üyeler, davetler ve kasanın kendisi dahil her şey. Yöneticiler bütün klasörleri görür.
report-created = Oluşturdu: { $item }
report-updated = Değiştirdi: { $item }
report-deleted = Sildi: { $item }
shared-title = Paylaşımlı kasalar
shared-hint = Klasörleri ekibinizle paylaşın. Her şey uçtan uca şifrelidir: sunucu adları ve parolaları hiçbir zaman görmez.
shared-manage = Üyeler ve ayarlar
shared-vault-line = { $role } · { $count } üye
shared-create = Paylaşımlı kasa oluştur
shared-join = Kodla katıl
shared-device = Bu bilgisayarı ekle (başka bilgisayardan kod)
shared-name = Paylaşımlı kasanın adı
shared-server = Sunucu adresi
shared-token = Oluşturma anahtarı (sunucu istiyorsa)
shared-create-hint = Sunucu yalnızca şifreli veri saklar. Kasanın ilk yöneticisi siz olursunuz.
shared-join-code = Davet kodu
shared-join-hint = Size gelen KWI2- kodunu yapıştırın. Kod bir kez kullanılabilir.
shared-device-code = Cihaz kodu
shared-device-hint = Diğer bilgisayarınızda Ayarlar > Paylaşım > “Başka bir bilgisayarımı bağla”yı seçin ve KWD1- kodunu 15 dakika içinde buraya yapıştırın. O bilgisayarın bütün paylaşımlı kasaları bu bilgisayara gelir.
shared-link = Başka bir bilgisayarımı bağla
shared-link-hint = Kod, kimliğinizi diğer bilgisayara taşır. O bilgisayar sizin adınıza çalıştığı için aşağıdaki paylaşımlı kasaların hepsi oraya gelir; tek bir kasa seçilemez. Diğer bilgisayarda Ayarlar > Paylaşım > “Bu bilgisayarı ekle”ye girin. Kod 15 dakika boyunca bir kez çalışır. Bir kasayı başka bir kişiyle paylaşmak için bunu değil, kasanın “Üyeler ve ayarlar” bölümündeki daveti kullanın.
shared-link-vaults = Bağlanacak kasalar: { $names }
shared-link-start = Kodu göster
shared-link-done = Kapat
shared-first-hint = Başka bir bilgisayarda { -product-name } ile paylaşımlı kasa kullanıyorsanız önce o bilgisayardan kod alıp “Bu bilgisayarı ekle” ile bu bilgisayarı bağlayın. Aksi halde bu bilgisayar sizi ayrı bir kişi olarak kaydeder ve iki kimlik sonradan birleştirilemez.
shared-create-submit = Oluştur
shared-join-submit = Katıl
shared-device-submit = Bu bilgisayarı ekle
shared-working = Çalışıyor…
sharing-subtitle = Rolünüz: { $role } · { $count } üye
sharing-tab-members = Üyeler
sharing-tab-invites = Davet et
sharing-tab-report = Değişiklikler
sharing-tab-vault = Kasa
sharing-you = siz
sharing-unnamed = (adsız)
sharing-role = Rol
sharing-scope-all = Tüm klasörler
sharing-scope-excluded = { $count } klasör hariç, yeniler dahil
sharing-scope-only = { $count ->
    [0] Klasör yok
   *[other] { $count } klasör
}
sharing-scope-mode-all = Tüm klasörler: ileride eklenecekler de dahil
sharing-scope-mode-only = Yalnızca seçtiklerim: yeni klasörler otomatik gitmez
sharing-scope-none = Hiç klasör seçilmedi: kişi yalnızca hiçbir klasörde olmayan kayıtları görür.
sharing-scope-legacy = Bu kişiye şu an yeni klasörler de otomatik gidiyor (eski ayar). Kaydederseniz yalnızca seçtikleriniz kalır.
sharing-scope-role-all = Yapılandırıcılar ve yöneticiler bütün klasörleri, ileride eklenecekleri de görür.
sharing-remove = Kasadan çıkar
sharing-remove-confirm = { $name } bu kasadan çıkarılacak. Erişimi hemen biter ve anahtarlar değiştirilir. Bilgisayarındaki kopya, oradaki { -product-name } sunucuya bir sonraki bağlanışında silinir. Görebildiği parolaları da değiştirmeniz önerilir.
sharing-remove-submit = Üyeyi çıkar
sharing-make-admin-title = Yönetici yap
sharing-make-admin-confirm = { $name } bütün klasörleri görebilecek, üyeleri yönetebilecek, sizi çıkarabilecek ve kasayı silebilecek. Onaylıyor musunuz?
sharing-make-admin-submit = Yönetici yap
sharing-working = Değişiklik uygulanıyor, gerekirse klasörler yeniden şifreleniyor…
sharing-gone = Bu paylaşımlı kasa artık bu bilgisayarda değil.
sharing-exposed-title = Çıkarılan kişi bu parolaları görebiliyordu; değiştirmeyi düşünün:
sharing-dismiss = Anladım
sharing-folders = Klasörler
sharing-no-folders = Bu kasada henüz ana klasör yok.
sharing-invite-title = Kişi davet et
sharing-invite-hint = Rolü ve göreceği klasörleri seçin. Kişi kodu girdiği anda erişir; sizin çevrimiçi olmanız gerekmez.
sharing-invite-name = Ad
sharing-invite-days = Kodun geçerlilik süresi
sharing-days = { $count } gün
sharing-invite-create = Kodu oluştur
sharing-code-hint = Bu kodu kişiye güvenilir bir yoldan gönderin (örn. Teams ya da e-posta). Koda sahip olan herkes, süresi dolana kadar bir kez katılabilir.
sharing-copy-code = Kodu kopyala
sharing-pending-title = Açık davetler
sharing-pending-none = Açık davet yok.
sharing-invite-line = { $name } · { $role } · { $date } tarihine kadar geçerli
sharing-revoke = İptal et
sharing-loading = Yükleniyor…
sharing-report-empty = Henüz değişiklik yok.
sharing-report-time = Ne zaman
sharing-report-who = Kim
sharing-report-what = Ne
sharing-report-unknown = (silinmiş ya da görünmüyor)
sharing-vault-title = Bu kasa
sharing-server = Sunucu: { $server }
sharing-vault-name = Kasa adı
sharing-rename = Yeniden adlandır
sharing-export-title = Yedek ve dışa aktarma
sharing-export-hint = Yönetici olarak kasanın tamamını parolalarıyla birlikte şifreli bir pakete ya da örneğin bir projenin sonunda teslim etmek için şifresiz CSV dosyasına aktarabilirsiniz. Tek bir klasör için paneldeki klasörü düzenleyin.
sharing-export-open = Dışa aktar…
sharing-danger-title = Ayrıl ya da sil
sharing-leave = Bu kasadan ayrıl
sharing-leave-local-title = Yalnızca bu bilgisayardan kaldır
sharing-leave-local = { $name } yalnızca bu bilgisayardan kaldırılsın mı? Sunucudaki üyeliğiniz sürer.
sharing-leave-local-submit = Bu bilgisayardan kaldır
sharing-leave-confirm = { $name } kasasından ayrılacaksınız. Bu bilgisayardaki kopyası silinir; geri dönmek için bir yöneticinin sizi yeniden davet etmesi gerekir.
sharing-leave-submit = Ayrıl
sharing-delete = Herkes için sil
sharing-delete-title = Kasayı herkes için sil
sharing-delete-confirm = { $name } kasası içindeki her şeyle birlikte bütün üyeler için silinecek. Bu işlem geri alınamaz.
sharing-sole-admin = Bu kasanın tek yöneticisi sizsiniz. Bu bilgisayarı kaybederseniz ya da { -product-name }'i sıfırlarsanız kasayı kimse yönetemez. Güvenilir bir üyeyi yönetici yapın ve Ayarlar > Paylaşım > “Başka bir bilgisayarımı bağla” ile ikinci bir bilgisayar ekleyin.
sharing-viewer-hint = Kişi davet etmek ve rolleri değiştirmek yalnızca yöneticilere açıktır.
folder-parent = Üst klasör
folder-actions = Klasör işlemleri
folder-action-export = Dışa aktar…
folder-action-export-hint = Yedek ya da başka biriyle paylaşmak için dosyaya kaydet
folder-action-copy = Paylaşımlı kasaya kopyala…
folder-action-copy-hint = Klasör burada da kalır
folder-action-move = Paylaşımlı kasaya taşı…
folder-action-move-hint = Kişisel kasanızdan silinir
folder-copy-title = Paylaşımlı kasaya kopyala
folder-move-title = Paylaşımlı kasaya taşı
folder-copy-explain = “{ $name }” klasörü, alt klasörleri ve { $count } kayıt (parolalarıyla) seçtiğiniz kasaya yeni bir ana klasör olarak kopyalanır. Klasör burada da kalır.
folder-move-explain = “{ $name }” klasörü, alt klasörleri ve { $count } kayıt (parolalarıyla) seçtiğiniz kasaya yeni bir ana klasör olarak taşınır ve kişisel kasanızdan silinir.
folder-target = Hedef kasa
editor-back = Geri
folder-copy-submit = Kopyala
folder-move-submit = Taşı
folder-delete-tree-confirm = “{ $name }” klasörü, alt klasörleri ve içindeki { $count } kayıt kalıcı olarak silinecek. Onaylıyor musunuz?
toast-shared-created = Paylaşımlı kasa oluşturuldu.
toast-shared-joined = Paylaşımlı kasaya katıldınız.
toast-shared-removed = { $name } kasasından çıkarıldınız; bu bilgisayardaki kopyası silindi.
toast-device-added = Bu bilgisayar bağlandı; { $count } paylaşımlı kasa geldi: { $names }
toast-invite-created = Davet kodu oluşturuldu.
toast-invite-revoked = Davet iptal edildi.
toast-member-removed = Üye çıkarıldı; anahtarlar değiştirildi.
toast-left = Kasadan ayrıldınız.
toast-folder-copied = { $count } kayıt kopyalandı.
toast-folder-moved = { $count } kayıt taşındı.
toast-folder-deleted = Klasör ve içindeki { $count } kayıt silindi.
shared-my-name = Adınız (üyelere görünür)

## Parola oluşturucu

generator-title = Parola oluştur
generator-open = Parola oluştur
generator-shortcut = Parola oluştur (Ctrl+G)
generator-hint = Değer bu bilgisayarda, güvenli rastgele sayı kaynağıyla üretilir; hiçbir yere kaydedilmez ve gönderilmez.
generator-kind = Tür
generator-kind-password = Parola
generator-kind-pin = PIN
generator-kind-key = Anahtar
generator-length = Uzunluk: { $count }
generator-upper = Büyük harf (A-Z)
generator-lower = Küçük harf (a-z)
generator-digits = Rakam (0-9)
generator-symbols = Özel karakter (!#$%…)
generator-avoid-ambiguous = Karışan karakterleri kullanma (0 O 1 l I)
generator-exclude = Şu karakterleri kullanma
generator-key-size = Boyut
generator-bytes = { $count } bayt ({ $bits } bit)
generator-key-format = Biçim
generator-format-hex = Onaltılık (hex)
generator-format-base64 = Base64
generator-format-base64-url = Base64 (adreslerde kullanılabilir)
generator-again = Yeniden üret
generator-strength = Yaklaşık { $bits } bit · { $word }
generator-weak = zayıf
generator-fair = orta
generator-strong = güçlü
generator-very-strong = çok güçlü
generator-copy = Kopyala
generator-new-entry = Yeni kayıt olarak kaydet
generator-use = Kullan
error-invalid-generator = Bu seçeneklerle değer üretilemez: en az bir karakter türü seçin ya da hariç tuttuğunuz karakterleri azaltın.
