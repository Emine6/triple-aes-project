# Web sürümü (animasyonlu simülatör)

`index.html` tek başına çalışan bir dosyadır; çift tıklayıp tarayıcıda açman yeterli. Kurulum gerekmez.

## Sahneler
1. **Triple-AES akışı** – E-D-E katmanlarından geçen bloğun animasyonu, çığ etkisi deneyi, K1=K2=K3 deneyi.
2. **AES'in içi** – SubBytes, ShiftRows, MixColumns, AddRoundKey adımlarının 4x4 matris üzerinde animasyonu.
3. **Ağ saldırısı (MitM)** – Alice, Eve, Bob; şifresiz / Triple-AES / Triple-AES + MAC modları.

## Notlar
- AES kodu `crypto_core.py`'nin JavaScript karşılığıdır; aynı girdilerle aynı çıktıyı verir (FIPS-197 test vektörüyle doğrulandı).
- Bütünlük kontrolü anahtarlı AES-CBC-MAC ile yapılır (anahtarı bilmeyen Eve doğru etiketi üretemez).
- Python masaüstü sürümü (`app_gui.py`) referans olarak korunmuştur.
