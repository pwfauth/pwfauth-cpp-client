<p align="center"><a href="README.md">English</a> · <a href="README.ar.md">العربية</a> · <b>Türkçe</b> · <a href="README.zh-CN.md">简体中文</a></p>

# Windows için PWF Auth · C++ 1.9.0

Bir test anahtarıyla oturum açın, ardından [geliştirici panelinde](https://pwfauth.com/) lisansı duraklatın. Uygulama bir sonraki oturum kontrolünde giriş ekranına döner ve nedenini gösterir. Müşteri hesabı, eklentiler ve korumalı dosyaları da deneyebilirsiniz.

![Anahtarla veya hesapla giriş](docs/login.png)

## Müşteri parolasını sıfırlama (1.9.0)

Kullanıcı adı ve müşteri portalında doğrulanmış e-posta ile kod isteyin. Tek kullanımlık kodu 15 dakika içinde yeni parolayla gönderin. İki adımlı doğrulama açıksa ikinci yöntem yerine üçüncü yöntemi kullanın. Altı haneyi metin olarak iletin. Ardından yeniden oturum açın.

~~~text
ForgotPassword(username, email)
ResetPassword(code, newPassword)
ResetPasswordWithOtp(code, newPassword, otp)
~~~

## Kurulum

1. [Kaynak kodu ZIP dosyasını](https://github.com/pwfauth/pwfauth-cpp-client/releases/tag/v1.9.0) indirin. `Get-FileHash` çıktısını yayımlanan SHA-256 değeriyle karşılaştırıp arşivi açın.
2. Visual Studio 2026 ile **Desktop development with C++**, Windows SDK ve vcpkg bileşenlerini kurun. `PWFAuthCpp.slnx` dosyasını açın, **Release / x64** seçin ve **Ctrl+F5** tuşlarına basın. İlk derlemede vcpkg, nlohmann-json paketini indirir.
3. Test uygulamanızın **App settings** sayfasındaki 64 karakterlik gizli anahtarı maskeli alana girin. İsterseniz `PWFAUTH_SECRET` ortam değişkenini kullanın. Uygulama değeri bir kez okur, kendi işlem ortamından kaldırır ve dosyaya kaydetmez.
4. İlk giriş bu bilgisayarı lisansa bağlayabilir. Test anahtarı kullanın. **Account** üzerinden giriş yapabilir veya hesap açabilirsiniz. Kayıtta kullanılan lisans anahtarı tüketilir. **Start a free trial**, uygulama izin veriyorsa cihazın deneme hakkını kullanır.

![Örnek verilerle oturum özeti](docs/dashboard.png)

## Deneyebileceğiniz işlemler

- **Overview** planı, kalan süreyi ve UTC cinsinden bitiş tarihini gösterir. Destek için sekiz haneli numarayı kopyalayın. **Diagnostics** yalnızca sürümü, giriş yöntemini, kontrol aralığını ve yanıt protokolünü kopyalar.
- **Add-ons** listesini yenileyin veya tek kullanımlık bir eklenti anahtarı girin. Panelde verdiğiniz yetkiler bir sonraki kontrolde görünür.
- **Protected files** sekmesinden bir dosya seçip yeni bir konuma kaydedin. İmza ve SHA-256 doğrulanır. Uygulama modülleri atlar ve indirilen dosyaları çalıştırmaz.
- **User variables** bölümünde `theme` için `dark` kaydedin. Adları listeleyebilir, değerleri okuyup değiştirebilir veya silebilirsiniz. Adlar 1–64 ASCII harfi, rakam, nokta, alt çizgi veya kısa çizgi içerir. Değerler UTF-8 biçiminde en fazla 4096 bayttır. Gizli bilgi kaydetmeyin.
- **Change password** tüm cihazlardaki oturumları kapatır. **Check for updates** uygulamanızın kararlı kanalını 1.9.0 ile karşılaştırır ve kurulum yapmaz.
- **Customer portal** tarayıcıda açılır. **Sign out** yerel oturumu kapatır ve sunucuya çıkış isteği gönderir.

## Lisansı taşıma

Cihaz sınırına ulaştığınızda anahtar sekmesinde taşıma seçeneği görünür. Onay verdiğinizde **tüm cihazların** bağlantısı kesilir ve açık oturumlar sona erer. Uygulama başarılı sıfırlamadan sonra bu bilgisayarda tekrar giriş yapar. Geliştiricinin kuralları ve bekleme süresi geçerlidir.

![Lisans taşıma seçeneği](docs/move-license.png)

## Entegrasyon ve test

`PwfClient.cpp`, `PwfClient.h`, `ProductionPolicy.h` ve `ServerPublicKey.h` dosyalarını birlikte kopyalayın. C++17 ve `PWFAuthCpp.vcxproj` içindeki bağlantı ayarlarını kullanın. `CheckUpdate` çağrısına kendi sürümünüzü verin. `StartHeartbeat` öncesinde `SetSessionEndedCallback` tanımlayın. Oturum bittiğinde arayüzü kendi iş parçacığında güncelleyin. Çıkışta `Logout` çağırın. `Success()` sonucunu kontrol edin. Ham yanıtları veya kimlik bilgilerini günlüğe yazmayın.

İstemci sabit HTTPS adreslerinde V2 imzalarını doğrular. Anahtarla giriş ve periyodik oturum kontrolü ayrıca şifrelenir. `CLIENT_TOO_OLD` güncelleme gerektirir. Yönetim anahtarlarını sunucuda tutun.

PowerShell 7 ile proje dizininde çalıştırın.

```powershell
pwsh -File .\tests\test.ps1
.\bin\Release\PWFAuthCpp.exe
```

Betik Debug ve Release sürümlerini derler. Açılış, şifreleme, arayüz ve dosya özeti kontrolleri çevrimdışı çalışır. Görselleri test verileriyle yenilemek için `-Screenshots` ekleyin. Canlı giriş için kendi uygulamanız ve bir test anahtarı veya müşteri hesabı gerekir.

[Customer portal](https://pwfauth.com/customer) · [Documentation](https://pwfauth.com/docs) · [YouTube](https://www.youtube.com/@pwfauth) · [1.7.1](https://github.com/pwfauth/pwfauth-cpp-client/tree/v1.7.1)
