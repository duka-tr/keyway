"""Store screenshots: 1920x1080, panel screenshot on the right, caption on the left."""
import os
import textwrap

from PIL import Image, ImageDraw, ImageFont

SP = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(SP, "shots")
OUT = os.path.join(SP, "out")
os.makedirs(OUT, exist_ok=True)
FONT = r"C:\Windows\Fonts\segoeui.ttf"
BOLD = r"C:\Windows\Fonts\segoeuib.ttf"
W, H = 1920, 1080

CAPTIONS = {
    "tr": [
        ("p2-tree", "Açık pencereye uyan kayıt en üstte",
         "KeyWay o an açık olan pencereyi tanır. Enter ile kullanıcı adı ve parolayı doğrudan pencereye doldurur."),
        ("p3-search", "Yazmaya başlayın, bulun",
         "Kayıt, sistem ya da kullanıcı adına göre anında arama."),
        ("p4-editor", "Düzeni siz kurarsınız",
         "Klasörler, ek alanlar, pencere eşleştirme ve otomatik doldurma biçimleri; istenirse parola hiç saklanmaz."),
        ("p5-signin", "Şifreli, yerel, sizin",
         "Kasanız bilgisayarınızda şifreli durur; hesap, telemetri ve reklam yok. Windows Hello ile açılır, kendiliğinden kilitlenir."),
    ],
    "en": [
        ("e2-tree", "The right entry for the window in front",
         "KeyWay recognizes the window in front. Enter types the user name and password straight into the window."),
        ("e3-search", "Start typing, find it",
         "Instant search by entry, system or user name."),
        ("e4-editor", "Organized your way",
         "Folders, extra fields, window matching and auto-type modes, or never store the password at all."),
        ("e5-signin", "Encrypted, local, yours",
         "Your vault stays encrypted on your computer: no account, no telemetry, no ads. Unlock with Windows Hello; it locks itself."),
    ],
}


def gradient():
    img = Image.new("RGB", (W, H))
    top, bottom = (22, 27, 48), (14, 17, 28)
    px = img.load()
    for y in range(H):
        t = y / (H - 1)
        c = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3))
        for x in range(W):
            px[x, y] = c
    return img


def logo(size):
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, 63, 63), radius=14, fill=(47, 91, 234))
    d.ellipse((14, 22, 34, 42), outline=(255, 255, 255), width=5)
    d.line((34, 32, 54, 32), fill=(20, 184, 166), width=5)
    d.line((46, 32, 46, 40), fill=(20, 184, 166), width=5)
    d.line((53, 32, 53, 38), fill=(20, 184, 166), width=5)
    return img.resize((size, size), Image.LANCZOS)


BASE = gradient()
for lang, items in CAPTIONS.items():
    for i, (name, title, sub) in enumerate(items, 1):
        img = BASE.copy().convert("RGBA")
        d = ImageDraw.Draw(img)
        shot = Image.open(os.path.join(SRC, name + ".png")).convert("RGBA")
        scale = (920 if shot.height > 1000 else 760) / shot.height
        shot = shot.resize((int(shot.width * scale), int(shot.height * scale)), Image.LANCZOS)
        x, y = W - shot.width - 180, (H - shot.height) // 2
        # soft shadow
        shadow = Image.new("RGBA", (shot.width + 80, shot.height + 80), (0, 0, 0, 0))
        ImageDraw.Draw(shadow).rounded_rectangle((40, 40, shot.width + 40, shot.height + 40), radius=18, fill=(0, 0, 0, 140))
        from PIL import ImageFilter
        shadow = shadow.filter(ImageFilter.GaussianBlur(24))
        img.alpha_composite(shadow, (x - 40, y - 30))
        img.alpha_composite(shot, (x, y))
        # caption
        left = 150
        tf = ImageFont.truetype(BOLD, 62)
        lines, cur = [], ""
        for word in title.split():
            trial = (cur + " " + word).strip()
            if d.textlength(trial, font=tf) > x - left - 90 and cur:
                lines.append(cur)
                cur = word
            else:
                cur = trial
        lines.append(cur)
        top = 260
        for j, line in enumerate(lines):
            d.text((left, top + j * 76), line, font=tf, fill=(240, 243, 248))
        top += len(lines) * 76 + 34
        for j, line in enumerate(textwrap.wrap(sub, 36)):
            d.text((left, top + j * 52), line, font=ImageFont.truetype(FONT, 36), fill=(170, 180, 198))
        # brand
        img.alpha_composite(logo(56), (left, 880))
        d.text((left + 76, 884), "KeyWay", font=ImageFont.truetype(BOLD, 34), fill=(240, 243, 248))
        d.text((left + 76, 926), "duka.tr", font=ImageFont.truetype(FONT, 24), fill=(140, 150, 170))
        img.convert("RGB").save(os.path.join(OUT, f"{lang}-{i}.png"), optimize=True)
        print(lang, i)
