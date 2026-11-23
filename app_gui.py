#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
app_gui.py - Triple-AES & Man-in-the-Middle (MitM) Eğitim Simülatörü
Dış kütüphane kullanmadan, tamamen yerleşik tkinter ve crypto_core ile çalışır.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import sys

try:
    from crypto_core import TripleAES, encrypt_text, decrypt_text
except ImportError:
    print("[HATA] crypto_core.py aynı klasörde bulunamadı!")
    sys.exit(1)


# --- DIŞ KÜTÜPHANESİZ ÇIĞ ETKİLİ (AVALANCHE) BÜTÜNLÜK DOĞRULAMA ---
def compute_integrity_tag(data_str):
    state = 0x811C9DC5
    for idx, ch in enumerate(data_str):
        val = ord(ch)
        state ^= (val + ((idx + 1) * 0x9E3779B9)) & 0xFFFFFFFF
        state = ((state << 7) | (state >> 25)) & 0xFFFFFFFF
        state = (state * 0x01000193) & 0xFFFFFFFF
    state ^= (state >> 16)
    state = (state * 0x85EBCA6B) & 0xFFFFFFFF
    state ^= (state >> 13)
    return f"{state:08x}"


# Her adımın matematiksel görevini açıklayan Türkçe rehber sözlüğü
STEP_DESCRIPTIONS = {
    "Initial Plaintext": "Başlangıç Durumu: Orijinal mesajın ilk 16 baytı (128 bit) 4x4 matrise yerleştirildi.",
    "Initial Ciphertext": "Ara Katman Girişi: AES-1'den çıkan şifreli blok, AES-2 deşifre katmanına girdi.",
    "SubBytes": "SubBytes (S-Box): Matristeki her bir bayt, doğrusal olmayan S-Box tablosundaki karşılığıyla değiştirildi.",
    "InvSubBytes": "InvSubBytes (Ters S-Box): Her bayt, ters S-Box tablosu kullanılarak geri dönüştürüldü.",
    "ShiftRows": "ShiftRows (Satır Kaydırma): Matris satırları sola doğru kaydırılarak baytların yeri karıştırıldı.",
    "InvShiftRows": "InvShiftRows (Ters Kaydırma): Kaydırılmış matris satırları sağa doğru eski konumuna alındı.",
    "MixColumns": "MixColumns (Sütun Karıştırma): Her sütun Galois Cismi GF(2^8) polinomlarıyla çarpılarak yayılım (diffusion) sağlandı.",
    "InvMixColumns": "InvMixColumns (Ters Sütun): Sütunlar ters Galois polinomlarıyla çarpılarak eski haline getirildi.",
    "AddRoundKey": "AddRoundKey (Tur Anahtarı): Durum matrisi, bu tura özel türetilen 128-bit alt anahtar ile XOR işlemine sokuldu.",
    "AddRoundKey (Final)": "Son Tur (Final): Son tur anahtarı ile XOR tamamlandı; bu katmanın çıktısı üretildi."
}


class CryptoMitMSimulator:
    def __init__(self, root):
        self.root = root
        self.root.title("Triple-AES (E-D-E) & Man-in-the-Middle (MitM) Güvenlik Simülatörü")
        self.root.geometry("1240x840")
        self.root.configure(bg="#1e1e2e")

        self.k1 = 0x2b7e151628aed2a6abf7158809cf4f3c
        self.k2 = 0x101112131415161718191a1b1c1d1e1f
        self.k3 = 0xa0a1a2a3a4a5a6a7a8a9aaabacadaeaf
        self.triple = TripleAES(self.k1, self.k2, self.k3)

        self.current_packet = None
        self.seq_counter = 1
        self.active_trace = []

        self._build_ui()

    def _build_ui(self):
        # --- ÜST BAŞLIK VE KONTROL PANELİ ---
        header = tk.Frame(self.root, bg="#181825", pady=10, padx=15)
        header.pack(fill="x")

        tk.Label(
            header,
            text="TRIPLE-AES & MAN-IN-THE-MIDDLE (MitM) AĞ GÜVENLİĞİ SİMÜLATÖRÜ",
            font=("Segoe UI", 13, "bold"),
            fg="#cdd6f4",
            bg="#181825"
        ).pack(side="left")

        mode_frame = tk.Frame(header, bg="#181825")
        mode_frame.pack(side="right")

        tk.Label(mode_frame, text="İletişim Kanalı Modu:", font=("Segoe UI", 10, "bold"), fg="#a6adc8", bg="#181825").pack(side="left", padx=8)
        self.mode_var = tk.StringVar(value="SECURE")

        tk.Radiobutton(
            mode_frame, text="Triple-AES (Şifreli / IPsec-ESP)", variable=self.mode_var, value="SECURE",
            font=("Segoe UI", 10, "bold"), fg="#a6e3a1", bg="#181825", selectcolor="#313244", activebackground="#181825"
        ).pack(side="left", padx=5)

        tk.Radiobutton(
            mode_frame, text="Şifresiz (Açık Metin)", variable=self.mode_var, value="INSECURE",
            font=("Segoe UI", 10, "bold"), fg="#f38ba8", bg="#181825", selectcolor="#313244", activebackground="#181825"
        ).pack(side="left", padx=5)

        # --- ORTA 3'LÜ PANEL (İSTEMCİ -> SALDIRGAN -> SUNUCU) ---
        main_frame = tk.Frame(self.root, bg="#1e1e2e", padx=12, pady=8)
        main_frame.pack(fill="both", expand=True)
        main_frame.columnconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        main_frame.columnconfigure(2, weight=1)
        main_frame.rowconfigure(0, weight=1)

        # 1. SOL PANEL: İSTEMCİ (ALICE)
        client_box = tk.LabelFrame(main_frame, text=" 1. İSTEMCİ (Gönderici - Alice) ", font=("Segoe UI", 10, "bold"), fg="#89b4fa", bg="#24273a", padx=10, pady=8)
        client_box.grid(row=0, column=0, sticky="nsew", padx=6)

        tk.Label(client_box, text="Gönderilecek Gizli Mesaj:", font=("Segoe UI", 9, "bold"), fg="#cad3f5", bg="#24273a").pack(anchor="w")
        self.client_input = tk.Text(client_box, height=3, font=("Consolas", 10), bg="#1e2030", fg="#ffffff", insertbackground="white")
        self.client_input.pack(fill="x", pady=(4, 8))
        self.client_input.insert("1.0", "Transfer Onayı: 25.000 TL")

        self.btn_send = tk.Button(
            client_box, text="Paketi Oluştur ve Ağa Gönder ➔", font=("Segoe UI", 10, "bold"),
            bg="#89b4fa", fg="#11111b", cursor="hand2", pady=5, command=self.send_from_client
        )
        self.btn_send.pack(fill="x", pady=(0, 10))

        tk.Label(client_box, text="Giden Paket Başlığı & Yükü:", font=("Segoe UI", 9, "bold"), fg="#a6adc8", bg="#24273a").pack(anchor="w")
        self.client_packet_view = tk.Text(client_box, height=10, font=("Consolas", 9), bg="#181926", fg="#a6e3a1", state="disabled")
        self.client_packet_view.pack(fill="both", expand=True, pady=4)

        # 2. ORTA PANEL: SALDIRGAN (MitM - EVE)
        mitm_box = tk.LabelFrame(main_frame, text=" 2. SALDIRGAN (Man-in-the-Middle - Eve) ", font=("Segoe UI", 10, "bold"), fg="#f38ba8", bg="#24273a", padx=10, pady=8)
        mitm_box.grid(row=0, column=1, sticky="nsew", padx=6)

        self.mitm_status_lbl = tk.Label(mitm_box, text="Durum: Ağ hattı dinleniyor...", font=("Segoe UI", 9, "bold"), fg="#f9e2af", bg="#24273a")
        self.mitm_status_lbl.pack(anchor="w", pady=(0, 6))

        tk.Label(mitm_box, text="Ağda Yakalanan Veri (Düzenleyip Saldırabilirsin):", font=("Segoe UI", 9), fg="#cad3f5", bg="#24273a").pack(anchor="w")
        self.mitm_payload_edit = tk.Text(mitm_box, height=5, font=("Consolas", 9), bg="#1e2030", fg="#f38ba8", insertbackground="white")
        self.mitm_payload_edit.pack(fill="x", pady=4)

        btn_row = tk.Frame(mitm_box, bg="#24273a")
        btn_row.pack(fill="x", pady=6)

        self.btn_tamper = tk.Button(
            btn_row, text="⚡ Veriyi Boz (Tamper)", font=("Segoe UI", 9, "bold"),
            bg="#f38ba8", fg="#11111b", cursor="hand2", pady=5, state="disabled", command=self.tamper_packet
        )
        self.btn_tamper.pack(side="left", fill="x", expand=True, padx=(0, 4))

        self.btn_forward = tk.Button(
            btn_row, text="Sunucuya İlet ➔", font=("Segoe UI", 9, "bold"),
            bg="#a6e3a1", fg="#11111b", cursor="hand2", pady=5, state="disabled", command=self.forward_to_server
        )
        self.btn_forward.pack(side="right", fill="x", expand=True, padx=(4, 0))

        tk.Label(mitm_box, text="Saldırgan Analizi:", font=("Segoe UI", 9, "bold"), fg="#a6adc8", bg="#24273a").pack(anchor="w", pady=(6, 0))
        self.mitm_analysis = tk.Text(mitm_box, height=6, font=("Consolas", 9), bg="#181926", fg="#f9e2af", state="disabled")
        self.mitm_analysis.pack(fill="both", expand=True, pady=4)

        # 3. SAĞ PANEL: SUNUCU (BOB)
        server_box = tk.LabelFrame(main_frame, text=" 3. SUNUCU (Alıcı - Bob) ", font=("Segoe UI", 10, "bold"), fg="#a6e3a1", bg="#24273a", padx=10, pady=8)
        server_box.grid(row=0, column=2, sticky="nsew", padx=6)

        self.server_verdict_lbl = tk.Label(
            server_box, text="PAKET BEKLENİYOR", font=("Segoe UI", 10, "bold"),
            fg="#11111b", bg="#a6adc8", pady=6
        )
        self.server_verdict_lbl.pack(fill="x", pady=(0, 8))

        tk.Label(server_box, text="Sunucu Doğrulama ve Deşifre Raporu:", font=("Segoe UI", 9, "bold"), fg="#cad3f5", bg="#24273a").pack(anchor="w")
        self.server_output = tk.Text(server_box, height=14, font=("Consolas", 9), bg="#181926", fg="#cdd6f4", state="disabled")
        self.server_output.pack(fill="both", expand=True, pady=4)

        # --- ALT PANEL: INTERAKTİF TRIPLE-AES (E-D-E) MATRİS İZLEYİCİ ---
        trace_box = tk.LabelFrame(
            self.root,
            text=" Triple-AES (E-D-E) Durum Matrisi Laboratuvarı (Değişen Hücreler Sarı Vurgulanır) ",
            font=("Segoe UI", 9, "bold"),
            fg="#cba6f7",
            bg="#181825",
            padx=12,
            pady=8
        )
        trace_box.pack(fill="x", padx=18, pady=(0, 12))

        trace_inner = tk.Frame(trace_box, bg="#181825")
        trace_inner.pack(fill="x")

        # Sol: Katman ve Adım Kontrolleri
        left_ctrl = tk.Frame(trace_inner, bg="#181825")
        left_ctrl.pack(side="left", anchor="n", padx=(0, 20))

        layer_row = tk.Frame(left_ctrl, bg="#181825")
        layer_row.pack(anchor="w", pady=(0, 6))
        tk.Label(layer_row, text="Triple-AES Katmanı:", font=("Segoe UI", 9, "bold"), fg="#cdd6f4", bg="#181825").pack(side="left", padx=(0, 8))

        self.layer_var = tk.StringVar(value="AES1")
        for lbl, val in [("1. AES-1 (Şifrele)", "AES1"), ("2. AES-2 (Çöz)", "AES2"), ("3. AES-3 (Şifrele)", "AES3")]:
            tk.Radiobutton(
                layer_row, text=lbl, variable=self.layer_var, value=val,
                font=("Segoe UI", 9), fg="#89dceb", bg="#181825", selectcolor="#313244",
                activebackground="#181825", command=self.on_layer_changed
            ).pack(side="left", padx=4)

        nav_row = tk.Frame(left_ctrl, bg="#181825")
        nav_row.pack(anchor="w", pady=(0, 6))

        self.btn_prev_step = tk.Button(nav_row, text="◀ Önceki", font=("Segoe UI", 9, "bold"), bg="#313244", fg="#cdd6f4", command=self.prev_step, padx=8)
        self.btn_prev_step.pack(side="left", padx=(0, 6))

        self.step_combo = ttk.Combobox(nav_row, state="readonly", width=36, font=("Consolas", 9))
        self.step_combo.pack(side="left")
        self.step_combo.bind("<<ComboboxSelected>>", self.on_step_selected)

        self.btn_next_step = tk.Button(nav_row, text="Sonraki ▶", font=("Segoe UI", 9, "bold"), bg="#313244", fg="#cdd6f4", command=self.next_step, padx=8)
        self.btn_next_step.pack(side="left", padx=(6, 0))

        self.step_desc_lbl = tk.Label(
            left_ctrl,
            text="Açıklama: Matris dönüşümlerini incelemek için Triple-AES modunda bir mesaj gönderin.",
            font=("Segoe UI", 9),
            fg="#a6e3a1",
            bg="#181825",
            wraplength=460,
            justify="left"
        )
        self.step_desc_lbl.pack(anchor="w", pady=(4, 0))

        # Orta: 4x4 Kare Matris Izgarası
        matrix_container = tk.Frame(trace_inner, bg="#11111b", bd=1, relief="solid", padx=10, pady=6)
        matrix_container.pack(side="left", padx=10)

        self.matrix_cells = []
        for r in range(4):
            row_widgets = []
            for c in range(4):
                cell = tk.Label(
                    matrix_container,
                    text="--",
                    width=6,
                    font=("Consolas", 10, "bold"),
                    fg="#cdd6f4",
                    bg="#1e1e2e",
                    bd=1,
                    relief="ridge",
                    pady=3
                )
                cell.grid(row=r, column=c, padx=3, pady=2)
                row_widgets.append(cell)
            self.matrix_cells.append(row_widgets)

        # Sağ: Renk Lejantı (Açıklama)
        legend_frame = tk.Frame(trace_inner, bg="#181825", padx=12)
        legend_frame.pack(side="left", anchor="n")
        tk.Label(legend_frame, text="Hücre Renk Anlamları:", font=("Segoe UI", 9, "bold"), fg="#cdd6f4", bg="#181825").pack(anchor="w", pady=(0, 4))
        tk.Label(legend_frame, text="■ Sarı Hücre: Bu adımda değeri değişen bayt", font=("Segoe UI", 8, "bold"), fg="#f9e2af", bg="#181825").pack(anchor="w")
        tk.Label(legend_frame, text="■ Gri Hücre: Önceki adımla aynı kalan bayt", font=("Segoe UI", 8), fg="#a6adc8", bg="#181825").pack(anchor="w", pady=(2, 0))

    def _set_text(self, widget, text):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.config(state="disabled")

    def _clear_matrix_grid(self):
        for r in range(4):
            for c in range(4):
                self.matrix_cells[r][c].config(text="--", fg="#6c7086", bg="#1e1e2e")

    def send_from_client(self):
        plaintext = self.client_input.get("1.0", "end").strip()
        if not plaintext:
            messagebox.showwarning("Uyarı", "Lütfen gönderilecek bir mesaj yazın.")
            return

        mode = self.mode_var.get()
        is_secure = (mode == "SECURE")

        if is_secure:
            payload = encrypt_text(self.triple, plaintext)
            protocol_label = "IPsec-ESP + Triple-AES (E-D-E)"
            self.on_layer_changed()
        else:
            payload = plaintext
            protocol_label = "RAW TCP / Plaintext (Korumasız)"
            self.active_trace = []
            self.step_combo["values"] = []
            self.step_combo.set("")
            self.step_desc_lbl.config(text="Açıklama: Şifresiz modda AES matris dönüşümü uygulanmadı.")
            self._clear_matrix_grid()

        integrity_tag = compute_integrity_tag(payload)

        self.current_packet = {
            "seq": self.seq_counter,
            "src": "192.168.1.10 (Alice)",
            "dst": "192.168.1.20 (Bob)",
            "protocol": protocol_label,
            "is_secure": is_secure,
            "payload": payload,
            "integrity_tag": integrity_tag,
            "original_payload": payload
        }
        self.seq_counter += 1

        client_info = (
            f"Sıra No (Seq) : #{self.current_packet['seq']}\n"
            f"Kaynak -> Hedef: {self.current_packet['src']} -> {self.current_packet['dst']}\n"
            f"Protokol       : {protocol_label}\n"
            f"Bütünlük Kodu  : 0x{integrity_tag}\n"
            f"----------------------------------------\n"
            f"Ağa Çıkan Veri :\n{payload}"
        )
        self._set_text(self.client_packet_view, client_info)

        self.mitm_status_lbl.config(text=f"Durum: #{self.current_packet['seq']} nolu paket YAKALANDI!", fg="#f38ba8")
        self.mitm_payload_edit.delete("1.0", "end")
        self.mitm_payload_edit.insert("1.0", payload)

        if is_secure:
            analysis_msg = (
                "[GİZLİLİK KONTROLÜ]: BAŞARILI!\n"
                "Saldırgan paketi yakaladı ancak veri Triple-AES ile şifreli olduğu için içeriği okuyamıyor.\n\n"
                "İsterseniz 'Veriyi Boz' butonuna basıp 'Sunucuya İlet' diyerek bütünlük testini deneyin."
            )
        else:
            analysis_msg = (
                "[GİZLİLİK İHLALİ]: KRİTİK RİSK!\n"
                "Veri şifresiz gönderildiği için saldırgan mesajı açıkça okudu!\n\n"
                "Yukarıdaki metni doğrudan değiştirip 'Sunucuya İlet' butonuna basabilirsiniz."
            )
        self._set_text(self.mitm_analysis, analysis_msg)

        self.btn_tamper.config(state="normal")
        self.btn_forward.config(state="normal")
        self.server_verdict_lbl.config(text="PAKET YOLDA (MitM Düğümünde Bekliyor)", bg="#f9e2af", fg="#11111b")

    def tamper_packet(self):
        if not self.current_packet:
            return

        current_text = self.mitm_payload_edit.get("1.0", "end").strip()
        if not current_text:
            return

        if self.current_packet["is_secure"]:
            first_char = "0" if current_text[0] != "0" else "f"
            tampered = first_char + current_text[1:]
        else:
            tampered = current_text.replace("25.000", "999.000") if "25.000" in current_text else current_text + " [HACKED]"

        self.mitm_payload_edit.delete("1.0", "end")
        self.mitm_payload_edit.insert("1.0", tampered)
        self.mitm_status_lbl.config(text="Durum: Paket içeriği SALDIRGAN TARAFINDAN DEĞİŞTİRİLDİ!", fg="#f38ba8")

    def forward_to_server(self):
        if not self.current_packet:
            return

        received_payload = self.mitm_payload_edit.get("1.0", "end").strip()
        expected_tag = self.current_packet["integrity_tag"]
        actual_tag = compute_integrity_tag(received_payload)
        was_modified = (received_payload != self.current_packet["original_payload"])

        self.btn_tamper.config(state="disabled")
        self.btn_forward.config(state="disabled")
        self.mitm_status_lbl.config(text="Durum: Paket sunucuya iletildi. Yeni paket bekleniyor...", fg="#a6adc8")

        if self.current_packet["is_secure"]:
            if actual_tag != expected_tag or was_modified:
                self.server_verdict_lbl.config(text="❌ PAKET REDDEDİLDİ (MitM Saldırısı Tespit Edildi!)", bg="#f38ba8", fg="#11111b")
                report = (
                    f"[GÜVENLİK ALARMI - BÜTÜNLÜK İHLALİ]\n"
                    f"Beklenen Doğrulama Kodu : 0x{expected_tag}\n"
                    f"Hesaplanan Kod          : 0x{actual_tag}  <-- UYUŞMADI!\n"
                    f"----------------------------------------\n"
                    f"SONUÇ: Paket yolda değiştirilmiş (Tampering)!\n"
                    f"Triple-AES / ESP bütünlük kontrolü müdahaleyi yakaladı ve paketi çöpe attı."
                )
                self._set_text(self.server_output, report)
            else:
                try:
                    decrypted_msg = decrypt_text(self.triple, received_payload)
                    self.server_verdict_lbl.config(text="✅ GÜVENLİ İLETİM (Gizlilik & Bütünlük Sağlandı)", bg="#a6e3a1", fg="#11111b")
                    report = (
                        f"[DOĞRULAMA BAŞARILI]\n"
                        f"Bütünlük Kodu : 0x{actual_tag} (Eşleşti)\n"
                        f"Şifre Çözme   : Triple-AES (E-D-E) Başarılı\n"
                        f"----------------------------------------\n"
                        f"SUNUCUYA ULAŞAN ORİJİNAL MESAJ:\n"
                        f"\"{decrypted_msg}\""
                    )
                    self._set_text(self.server_output, report)
                except Exception as e:
                    self.server_verdict_lbl.config(text="❌ DEŞİFRE HATASI (Bozuk Blok)", bg="#f38ba8", fg="#11111b")
                    self._set_text(self.server_output, f"Paket bozulduğu için çözülemedi: {e}")
        else:
            if was_modified:
                self.server_verdict_lbl.config(text="⚠️ SAHTE VERİ KABUL EDİLDİ (Koruma Yok!)", bg="#fab387", fg="#11111b")
                report = (
                    f"[KRİTİK GÜVENLİK ZAFİYETİ]\n"
                    f"Kanal şifresiz olduğu için sunucu araya girildiğini fark edemedi!\n"
                    f"----------------------------------------\n"
                    f"SUNUCUNUN GERÇEK SANDIĞI SAHTE MESAJ:\n"
                    f"\"{received_payload}\""
                )
            else:
                self.server_verdict_lbl.config(text="⚠️ İLETİLDİ ANCAK DİNLENDİ (Gizlilik Yok)", bg="#f9e2af", fg="#11111b")
                report = (
                    f"[GİZLİLİK UYARISI]\n"
                    f"Mesaj değiştirilmedi ancak şifresiz aktarıldığı için saldırgan tarafından okundu.\n"
                    f"----------------------------------------\n"
                    f"GELEN MESAJ:\n"
                    f"\"{received_payload}\""
                )
            self._set_text(self.server_output, report)

    def on_layer_changed(self):
        layer = self.layer_var.get()
        if layer == "AES1":
            self.active_trace = self.triple.aes1.trace
        elif layer == "AES2":
            self.active_trace = self.triple.aes2.trace
        else:
            self.active_trace = self.triple.aes3.trace

        if not self.active_trace:
            return

        options = [
            f"Adım {idx+1:02d} | Tur {item['round']:02d} - {item['step']}"
            for idx, item in enumerate(self.active_trace)
        ]
        self.step_combo["values"] = options
        self.step_combo.current(0)  # Başlangıçtan itibaren adım adım ilerlemek için 1. adımı seç
        self.on_step_selected()

    def prev_step(self):
        idx = self.step_combo.current()
        if idx > 0:
            self.step_combo.current(idx - 1)
            self.on_step_selected()

    def next_step(self):
        idx = self.step_combo.current()
        if 0 <= idx < len(self.active_trace) - 1:
            self.step_combo.current(idx + 1)
            self.on_step_selected()

    def on_step_selected(self, event=None):
        idx = self.step_combo.current()
        if idx < 0 or idx >= len(self.active_trace):
            return

        current_item = self.active_trace[idx]
        curr_m = current_item["matrix"]
        prev_m = self.active_trace[idx - 1]["matrix"] if idx > 0 else None

        for r in range(4):
            for c in range(4):
                val = curr_m[r][c]
                # Önceki adıma göre değeri değişen hücreleri sarı ile vurgula
                if prev_m and val != prev_m[r][c]:
                    self.matrix_cells[r][c].config(text=f"0x{val}", fg="#11111b", bg="#f9e2af")
                else:
                    self.matrix_cells[r][c].config(text=f"0x{val}", fg="#cdd6f4", bg="#1e1e2e")

        step_name = current_item["step"]
        desc = STEP_DESCRIPTIONS.get(step_name, f"Tur {current_item['round']} - {step_name} işlemi uygulandı.")
        self.step_desc_lbl.config(text=f"Açıklama: {desc}")


if __name__ == "__main__":
    root = tk.Tk()
    app = CryptoMitMSimulator(root)
    root.mainloop()