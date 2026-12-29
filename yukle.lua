-- SOLSTICE (eski adi Fisch Hub) yukleyici. Executor'a yalniz su satiri yapistir:
-- loadstring(game:HttpGet("https://raw.githubusercontent.com/Nestyyyyyy/fisch-hub/main/yukle.lua"))()
-- Asil script sifreli (paket.txt). Key siteden alinir, suresi dolana kadar bu bilgisayarda hatirlanir.
local YER, KLASOR = "https://raw.githubusercontent.com/Nestyyyyyy/fisch-hub/main/", "fisch_hub"
local SUNUCU = "https://key.solstice-hub.workers.dev" -- key sunucusunun adresi (sunucu/worker.js), sonunda / yok. Bosken paket FISCH_ANAHTAR ile acilir (yalniz deneme)
local dosya = readfile and writefile and isfile
if type(getgenv) == "function" then getgenv().FISCH_YUKLE = 'loadstring(game:HttpGet("' .. YER .. 'yukle.lua"))()' end

-- sha256 + chacha8 (saf Luau; string.pack/unpack ve bit32 disinda hicbir seye dayanmaz)
local bxor, band, rrot, lrot, rsh, bnot = bit32.bxor, bit32.band, bit32.rrotate, bit32.lrotate, bit32.rshift, bit32.bnot
local K = {}
do
	local function kes(x) return math.floor((x % 1) * 4294967296) end
	local n, p = 0, 2
	while n < 64 do
		local asal = true
		for d = 2, math.floor(math.sqrt(p)) do if p % d == 0 then asal = false; break end end
		if asal then n = n + 1; K[n] = kes(p ^ (1 / 3)) end
		p = p + 1
	end
end
local function sha256(m)
	local h1, h2, h3, h4, h5, h6, h7, h8 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
	local boy = #m
	m = m .. "\128" .. string.rep("\0", (55 - boy) % 64) .. string.pack(">I4I4", 0, boy * 8)
	local w = table.create(64, 0)
	for o = 1, #m, 64 do
		for i = 1, 16 do w[i] = string.unpack(">I4", m, o + i * 4 - 4) end
		for i = 17, 64 do
			local a, b = w[i - 15], w[i - 2]
			w[i] = (w[i - 16] + bxor(rrot(a, 7), rrot(a, 18), rsh(a, 3)) + w[i - 7] + bxor(rrot(b, 17), rrot(b, 19), rsh(b, 10))) % 4294967296
		end
		local a, b, c, d, e, f, g, h = h1, h2, h3, h4, h5, h6, h7, h8
		for i = 1, 64 do
			local t1 = h + bxor(rrot(e, 6), rrot(e, 11), rrot(e, 25)) + bxor(band(e, f), band(bnot(e), g)) + K[i] + w[i]
			local t2 = bxor(rrot(a, 2), rrot(a, 13), rrot(a, 22)) + bxor(band(a, b), band(a, c), band(b, c))
			h, g, f, e, d, c, b, a = g, f, e, (d + t1) % 4294967296, c, b, a, (t1 + t2) % 4294967296
		end
		h1, h2, h3, h4 = (h1 + a) % 4294967296, (h2 + b) % 4294967296, (h3 + c) % 4294967296, (h4 + d) % 4294967296
		h5, h6, h7, h8 = (h5 + e) % 4294967296, (h6 + f) % 4294967296, (h7 + g) % 4294967296, (h8 + h) % 4294967296
	end
	return string.pack(">I4I4I4I4I4I4I4I4", h1, h2, h3, h4, h5, h6, h7, h8)
end
local function onalti(s) return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end
-- anahtar + tuz -> sifre anahtari ve kontrol damgasi
local function turet(anahtar, tuz)
	local k = sha256(tuz .. anahtar)
	for _ = 1, 1500 do k = sha256(k .. anahtar) end
	return sha256(k .. "sifre"), onalti(sha256(k .. "kontrol")):sub(1, 24)
end
local function coz(veri, gizli, nefes)
	local k1, k2, k3, k4, k5, k6, k7, k8 = string.unpack("<I4I4I4I4I4I4I4I4", gizli)
	local out, n = table.create(#veri // 64 + 1), 0
	local dolgu = (64 - #veri % 64) % 64
	local s = veri .. string.rep("\0", dolgu)
	local sayac = 0
	for o = 1, #s, 64 do
		sayac = sayac + 1
		local a0, a1, a2, a3 = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
		local b0, b1, b2, b3, c0, c1, c2, c3 = k1, k2, k3, k4, k5, k6, k7, k8
		local d0, d1, d2, d3 = sayac, 0, 0, 0
		for _ = 1, 4 do
			a0 = band(a0 + b0, 0xffffffff); d0 = lrot(bxor(d0, a0), 16); c0 = band(c0 + d0, 0xffffffff); b0 = lrot(bxor(b0, c0), 12); a0 = band(a0 + b0, 0xffffffff); d0 = lrot(bxor(d0, a0), 8); c0 = band(c0 + d0, 0xffffffff); b0 = lrot(bxor(b0, c0), 7)
			a1 = band(a1 + b1, 0xffffffff); d1 = lrot(bxor(d1, a1), 16); c1 = band(c1 + d1, 0xffffffff); b1 = lrot(bxor(b1, c1), 12); a1 = band(a1 + b1, 0xffffffff); d1 = lrot(bxor(d1, a1), 8); c1 = band(c1 + d1, 0xffffffff); b1 = lrot(bxor(b1, c1), 7)
			a2 = band(a2 + b2, 0xffffffff); d2 = lrot(bxor(d2, a2), 16); c2 = band(c2 + d2, 0xffffffff); b2 = lrot(bxor(b2, c2), 12); a2 = band(a2 + b2, 0xffffffff); d2 = lrot(bxor(d2, a2), 8); c2 = band(c2 + d2, 0xffffffff); b2 = lrot(bxor(b2, c2), 7)
			a3 = band(a3 + b3, 0xffffffff); d3 = lrot(bxor(d3, a3), 16); c3 = band(c3 + d3, 0xffffffff); b3 = lrot(bxor(b3, c3), 12); a3 = band(a3 + b3, 0xffffffff); d3 = lrot(bxor(d3, a3), 8); c3 = band(c3 + d3, 0xffffffff); b3 = lrot(bxor(b3, c3), 7)
			a0 = band(a0 + b1, 0xffffffff); d3 = lrot(bxor(d3, a0), 16); c2 = band(c2 + d3, 0xffffffff); b1 = lrot(bxor(b1, c2), 12); a0 = band(a0 + b1, 0xffffffff); d3 = lrot(bxor(d3, a0), 8); c2 = band(c2 + d3, 0xffffffff); b1 = lrot(bxor(b1, c2), 7)
			a1 = band(a1 + b2, 0xffffffff); d0 = lrot(bxor(d0, a1), 16); c3 = band(c3 + d0, 0xffffffff); b2 = lrot(bxor(b2, c3), 12); a1 = band(a1 + b2, 0xffffffff); d0 = lrot(bxor(d0, a1), 8); c3 = band(c3 + d0, 0xffffffff); b2 = lrot(bxor(b2, c3), 7)
			a2 = band(a2 + b3, 0xffffffff); d1 = lrot(bxor(d1, a2), 16); c0 = band(c0 + d1, 0xffffffff); b3 = lrot(bxor(b3, c0), 12); a2 = band(a2 + b3, 0xffffffff); d1 = lrot(bxor(d1, a2), 8); c0 = band(c0 + d1, 0xffffffff); b3 = lrot(bxor(b3, c0), 7)
			a3 = band(a3 + b0, 0xffffffff); d2 = lrot(bxor(d2, a3), 16); c1 = band(c1 + d2, 0xffffffff); b0 = lrot(bxor(b0, c1), 12); a3 = band(a3 + b0, 0xffffffff); d2 = lrot(bxor(d2, a3), 8); c1 = band(c1 + d2, 0xffffffff); b0 = lrot(bxor(b0, c1), 7)
		end
		local w1, w2, w3, w4, w5, w6, w7, w8, w9, wa, wb, wc, wd, we, wf, wg = string.unpack("<I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4", s, o)
		n = n + 1
		out[n] = string.pack("<I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4",
			bxor(w1, band(a0 + 0x61707865, 0xffffffff)), bxor(w2, band(a1 + 0x3320646e, 0xffffffff)), bxor(w3, band(a2 + 0x79622d32, 0xffffffff)), bxor(w4, band(a3 + 0x6b206574, 0xffffffff)),
			bxor(w5, band(b0 + k1, 0xffffffff)), bxor(w6, band(b1 + k2, 0xffffffff)), bxor(w7, band(b2 + k3, 0xffffffff)), bxor(w8, band(b3 + k4, 0xffffffff)),
			bxor(w9, band(c0 + k5, 0xffffffff)), bxor(wa, band(c1 + k6, 0xffffffff)), bxor(wb, band(c2 + k7, 0xffffffff)), bxor(wc, band(c3 + k8, 0xffffffff)),
			bxor(wd, band(d0 + sayac, 0xffffffff)), bxor(we, d1), bxor(wf, d2), bxor(wg, d3))
		if nefes and n % 1500 == 0 then nefes() end
	end
	return table.concat(out):sub(1, #veri)
end

local B64 = {}
for i, c in ipairs({ ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"):byte(1, 64) }) do B64[c] = i - 1 end
local function b64(s)
	s = s:gsub("[^%w%+/]", "")
	local out, n, byte, char = table.create(#s // 4 + 1), 0, string.byte, string.char
	for i = 1, #s - 3, 4 do
		local a, b, c, d = byte(s, i, i + 3)
		local v = B64[a] * 262144 + B64[b] * 4096 + B64[c] * 64 + B64[d]
		n = n + 1
		out[n] = char(v // 65536, v // 256 % 256, v % 256)
	end
	local k = #s % 4
	if k > 1 then
		local a, b, c = byte(s, #s - k + 1, #s)
		local v = B64[a] * 262144 + B64[b] * 4096 + (c and B64[c] * 64 or 0)
		n = n + 1
		out[n] = k == 3 and char(v // 65536, v // 256 % 256) or char(v // 65536)
	end
	return table.concat(out)
end

-- DIL: herkes Ingilizce baslar; dil.json'da elle secilmis Turkce varsa Turkce (kod/dil.lua ile ayni kural)
local EN = {
	["Solstice açılmadı"] = "Solstice did not open",
	["Bu executor'da loadstring yok"] = "This executor has no loadstring",
	["Sürüm bilgisi alınamadı. İnternetini kontrol et, sonra tekrar dene."] = "Could not read the version. Check your internet, then try again.",
	["Yeni sürüm indirilemedi. İnternetini kontrol et, sonra tekrar dene."] = "Could not download the new version. Check your internet, then try again.",
	["Keyinin süresi doldu. Yeni key al."] = "Your key has expired. Get a new one.",
	["Key sunucusu cevap vermiyor. Birkaç dakika sonra tekrar dene."] = "The key server is not answering. Try again in a few minutes.",
	["Keyini gir"] = "Enter your key",
	["Anahtarını gir"] = "Enter your key",
	["Süresi dolana kadar bir daha sorulmaz."] = "You won't be asked again until it expires.",
	["Bu bilgisayarda bir kez sorulur, sonra hatırlanır."] = "Asked once on this computer, then remembered.",
	["Aç"] = "Open",
	["Key al"] = "Get key",
	["Keyin yoksa Key al'a bas, ücretsiz."] = "No key yet? Press Get key, it's free.",
	["Bağlantı kopyalandı. Tarayıcına yapıştır, keyini al, buraya yapıştır."] = "Link copied. Paste it in your browser, get your key, paste it here.",
	["Kutudaki adresi kopyala, tarayıcında aç."] = "Copy the address in the box and open it in your browser.",
	["Bakılıyor..."] = "Checking...",
	["Bağlantın hazırlanıyor..."] = "Getting your link...",
	["Önce keyini yaz."] = "Type your key first.",
	["Eski anahtarlar kapandı. Key al'a basıp yeni key al."] = "Old keys are closed. Press Get key to get a new one.",
	["Önce anahtarını yaz."] = "Type your key first.",
	["Bu key geçmiyor. Harfleri ve tireleri kontrol et."] = "This key doesn't work. Check the letters and dashes.",
	["Bu anahtar geçmiyor. Harfleri ve tireleri kontrol et."] = "This key doesn't work. Check the letters and dashes.",
	["Keyin "] = "Your key works for ",
	[" gün"] = " more days",
	[" saat"] = " more hours",
	[" dakika"] = " more minutes",
	["Oyun bilgisi indiriliyor, birkaç saniye sürer"] = "Downloading game data, takes a few seconds",
	["Yeni sürüm indiriliyor"] = "Downloading the new version",
	["İlk kurulum, dosyalar indiriliyor"] = "First setup, downloading files",
	["Derlenmedi: "] = "Did not compile: ",
	["Script indirilemedi. Birkaç dakika sonra tekrar dene."] = "Could not download the script. Try again in a few minutes.",
	["Yeni sürüm açılamadı, önceki sürümle açıldı. Düzeltmesi gelince kendisi yenilenir"] = "The new version could not open, so the previous one did. It updates itself when the fix arrives",
	[" daha geçerli"] = "",
	[" daha hazır değil. Solstice şimdilik yalnız Fisch'te çalışıyor."] = " is not ready yet. For now Solstice works in Fisch only.",
}
local INGILIZCE = true -- 1.0: herkes Ingilizce baslar, Turkce elle secildiyse ("sec") gecer (kod/dil.lua ile ayni kural)
do
	local ok, d = pcall(function() return isfile("fisch_hub/dil.json") and readfile("fisch_hub/dil.json") or "" end)
	d = ok and tostring(d) or ""
	if d:find('"tr"', 1, true) and d:find('"sec"', 1, true) then INGILIZCE = false end
end
local function T(s) return INGILIZCE and EN[s] or s end

local function bildir(baslik, s)
	pcall(function() game:GetService("StarterGui"):SetCore("SendNotification", { Title = baslik, Text = tostring(s):sub(1, 180), Duration = 12 }) end)
end
local function oku(ad)
	if not dosya then return nil end
	local ok, r = pcall(function() return isfile(ad) and readfile(ad) or nil end)
	return ok and r or nil
end
local function yaz(ad, s) return dosya and pcall(writefile, ad, s) or false end
local function hata(s)
	warn("[FISCH HUB] " .. tostring(s))
	yaz("FISCH_HATA.txt", tostring(s))
	bildir(T("Solstice açılmadı"), s)
end
local function indir(ad, sinir, kez) -- sinir: bir denemenin en uzun suresi (sn). Internet hic cevap vermezse acilis sonsuza kadar beklemesin
	local iyi -- onceki denemenin gec gelen cevabi da gecerli
	for i = 1, kez or 3 do
		local bitti
		task.spawn(function()
			local ok, r = pcall(function() return game:HttpGet((ad:find("^https://") and ad .. "&v=" or YER .. ad .. "?v=") .. os.time() .. i) end)
			if ok and type(r) == "string" and #r > 0 and r:sub(1, 4) ~= "404:" then iyi = iyi or r end
			bitti = true
		end)
		local t = os.clock()
		while not (iyi or bitti) and os.clock() - t < (sinir or 25) do task.wait(0.05) end
		if iyi then return iyi end
		if i < (kez or 3) then task.wait(1) end
	end
	return iyi
end
local function sade(s) return (tostring(s):upper():gsub("[^%w%-]", "")) end

if not loadstring then return hata(T("Bu executor'da loadstring yok")) end
if makefolder then pcall(function() if not (isfolder and isfolder(KLASOR)) then makefolder(KLASOR) end end) end

-- Ilk satir: yapi|boy|tuz|kontrol. Hem surum.txt'de hem paketin basinda var. GitHub dosyalari 5 dakika onbellekte
-- tutuyor, ikisi farkli surumden gelebilir. Paket hep kendi basligiyla cozulur.
-- Her oyunun paketi ayri dosyada: apl_paket.txt, apl_surum.txt (Anime Pixel Legends). Fisch'inki on eksiz. Key, resimler ve site ortak.
local ON = ({ [10774764208] = "apl_", [994732206] = "bf_" })[game.GameId] or ""
local HAZIRLANAN = ({ apl_ = "Anime Pixel Legends", bf_ = "Blox Fruits" })[ON] -- bitmemis oyun: yalniz yonetici keyi acar (kullanici istegi 29.12). Bitince adini buradan sil
local PAKET = KLASOR .. "/" .. ON .. "paket.txt"
local SARMA = {} -- tuz -> cozme anahtarinin key sunucusuna kilitli hali (basligin 5. alani, eski surumlerde yok)
local function ayir(s)
	if not s then return nil end
	local yapi, boy, tuz, kontrol, sarma = s:match("^([^|\n]+)|(%d+)|(%x+)|(%x+)|?(%x*)")
	if yapi and #sarma > 0 then SARMA[tuz] = sarma end
	return yapi and { ad = yapi .. "|" .. tuz, yapi = yapi, boy = tonumber(boy), tuz = tuz, kontrol = kontrol } or nil
end
local eldeki = oku(PAKET)
local bende = ayir(eldeki)
local yeni = ayir(indir(ON .. "surum.txt", 12, bende and 2 or 3)) -- elde kopya varken uzun beklenmez
-- eldeki paket daha yeniyse (script guncellemeyi onceden indirdiyse, GitHub'in onbellegi hala eskiyi veriyor olabilir) o kullanilir
local function sira(v)
	local d, m, h, n = v.ad:match("(%d+)%.(%d+) (%d+):(%d+)")
	return d and (tonumber(m) * 31 + tonumber(d)) * 1440 + tonumber(h) * 60 + tonumber(n) or 0
end
if bende and yeni then
	-- tarihte yil yok. Onbellek dakikalarla olculur: eldeki en cok bir gun ileriyse o gecerli, degilse sitedeki yenidir
	local fark = (sira(bende) - sira(yeni)) % 535680
	if fark > 0 and fark < 1440 then yeni = bende end
end
local surum = yeni or bende
if not surum then return hata(T("Sürüm bilgisi alınamadı. İnternetini kontrol et, sonra tekrar dene.")) end

---------------- anahtar
local gizli -- o surumun cozme anahtari
local cevap, uzar, fark = nil, false, 0 -- cevap: sunucunun son sozu ("ok", "hayir", nil: cevap yok). uzar: key sayfadan alinmis, suresi uzatilabilir. fark: sunucunun saati - bu bilgisayarin saati
local yon = false -- yonetici keyi: yalniz sitenin yonetim panelinden verilir, scriptte Yönetici bolumunu acar
local ret, bitis -- ret: sunucu bu keyi neden kabul etmedi. bitis: keyin son ani (0: suresiz)
local IZIN, IZIN_YER = {}, KLASOR .. "/izin.txt" -- satir: tuz|key izi|anahtar|bitis[|y] (y: yonetici keyi). Diskteki kopya yalniz sunucu CEVAP VERMEZSE kullanilir
local function cihaz() -- kimlik disari cikmaz, yalniz ozeti gider
	local id
	for _, f in ipairs({ function() return gethwid() end, function() return game:GetService("RbxAnalyticsService"):GetClientId() end }) do
		local ok, r = pcall(f)
		if ok and type(r) == "string" and #r > 7 then id = r; break end
	end
	if not id then
		id = oku(KLASOR .. "/cihaz.txt")
		if not id or #id < 8 then
			id = os.time() .. "-" .. math.random(1, 2 ^ 31 - 1) .. "-" .. math.random(1, 2 ^ 31 - 1)
			yaz(KLASOR .. "/cihaz.txt", id)
		end
	end
	return onalti(sha256("fisch-hub-cihaz" .. id)):sub(1, 32)
end
local function sunucudan(k, v)
	local var = IZIN[v.tuz]
	if var then gizli = var; return true end
	local sarma = SARMA[v.tuz]
	if not sarma then ret = "Yeni sürüm indirilemedi. İnternetini kontrol et, sonra tekrar dene."; return false end
	local iz = onalti(sha256("iz" .. k)):sub(1, 16)
	local r = indir(SUNUCU .. "/ac?k=" .. k .. "&c=" .. cihaz() .. "&s=" .. sarma .. "&z=" .. v.tuz .. "&g=" .. (ON == "" and "fisch" or ON:sub(1, -2)) .. (INGILIZCE and "&d=en" or ""), 12, 2) or ""
	local g, b, t = r:match("^OK|(%x+)|(%d+)|(%d+)")
	cevap = g and "ok" or r:find("^HAYIR|") and "hayir" or nil
	if t then uzar, yon, fark = r:find("|al$") ~= nil, r:find("|yon$") ~= nil, tonumber(t) - os.time() end
	local satirlar = {}
	for tz, i, gg, bb, y in (oku(IZIN_YER) or ""):gmatch("(%x+)|(%x+)|(%x+)|(%d+)(|?y?)") do
		if i == iz then
			if not g and tz == v.tuz and not r:find("^HAYIR|") then
				if tonumber(bb) > 0 and tonumber(bb) < os.time() then ret = "Keyinin süresi doldu. Yeni key al."; return false end
				g, b, yon = gg, bb, y == "|y"
			elseif tz ~= v.tuz then satirlar[#satirlar + 1] = table.concat({ tz, i, gg, bb }, "|") .. y end
		end
	end
	if not g or #g ~= 64 then
		ret = r:match("^HAYIR|%w+|(.+)$")
		if ret then yaz(IZIN_YER, "") else ret = "Key sunucusu cevap vermiyor. Birkaç dakika sonra tekrar dene." end
		return false
	end
	if t then
		table.insert(satirlar, 1, table.concat({ v.tuz, iz, g, b }, "|") .. (yon and "|y" or ""))
		yaz(IZIN_YER, table.concat(satirlar, "\n", 1, math.min(8, #satirlar))) -- iki oyunun paketi ve saglam kopyasi, veri
	end
	gizli = g:gsub("%x%x", function(h) return string.char(tonumber(h, 16)) end)
	IZIN[v.tuz], bitis = gizli, tonumber(b)
	return true
end
local function dogru(k, v)
	if not k or #k < 8 then return false end
	if SUNUCU ~= "" then -- ortak anahtar yok: her paketin sifresi rastgele, yalniz key sunucusu acar
		if k:sub(1, 3) == "FH-" then return sunucudan(k, v) end
		if #k > 14 then ret = "Eski anahtarlar kapandı. Key al'a basıp yeni key al." end
		return false
	end
	local g, damga = turet(k, v.tuz)
	if damga ~= v.kontrol then return false end
	gizli = g
	return true
end
local function baglanti() -- bu bilgisayara ozel sayfa: key de ona bagli cikar, gunluk sinir ona gore. Cevap yoksa duz sayfa (ne yapilacagini soyler). Donus: adres ya da nil, sebep
	local r = indir(SUNUCU .. "/bag?c=" .. cihaz() .. (INGILIZCE and "&d=en" or ""), 10, 2) or ""
	local jeton, sebep = r:match("^BAG|(%w+)"), r:match("^HAYIR|%w+|(.+)$")
	if sebep then return nil, sebep end
	return SUNUCU .. "/al" .. (jeton and "/" .. jeton or "")
end
local function sor(neden)
	local pg = game:GetService("Players").LocalPlayer:WaitForChild("PlayerGui")
	local eski = pg:FindFirstChild("FischHubAnahtar")
	if eski then eski:Destroy() end
	local function koy(sinif, ust, oz)
		local o = Instance.new(sinif)
		for k, v in pairs(oz) do o[k] = v end
		o.Parent = ust
		return o
	end
	local function rgb(r, g, b) return Color3.fromRGB(r, g, b) end
	local KOPUK, SOLUK, KUTU, CIZGI, KOYU = rgb(244, 244, 245), rgb(162, 162, 169), rgb(28, 28, 31), rgb(41, 41, 45), rgb(17, 17, 19) -- menunun ve sitenin renkleri
	local ekran = koy("ScreenGui", nil, { Name = "FischHubAnahtar", ResetOnSpawn = false, DisplayOrder = 60, ZIndexBehavior = Enum.ZIndexBehavior.Sibling })
	local kart = koy("Frame", ekran, { AnchorPoint = Vector2.new(0.5, 0.5), Position = UDim2.new(0.5, 0, 0.45, 0), Size = UDim2.fromOffset(410, 212), BackgroundColor3 = KOYU, BorderSizePixel = 0, Active = true })
	koy("UICorner", kart, { CornerRadius = UDim.new(0, 18) })
	koy("UIStroke", kart, { Color = CIZGI, Thickness = 1 })
	pcall(function() -- telefon: klavye ekranin alt yarisini kapatir, kart yukarida durur. Yalniz yer: okunamazsa ortada kalir
		local v = workspace.CurrentCamera.ViewportSize
		if game:GetService("UserInputService").TouchEnabled == true and math.min(v.X, v.Y) < 600 then kart.AnchorPoint, kart.Position = Vector2.new(0.5, 0), UDim2.new(0.5, 0, 0, 2) end
	end)
	koy("Frame", kart, { Position = UDim2.fromOffset(0, 57), Size = UDim2.new(1, 0, 0, 1), BackgroundColor3 = CIZGI, BorderSizePixel = 0 })
	local function yazi(x, y, w, h, s, boy, renk, kalin)
		return koy("TextLabel", kart, { Position = UDim2.fromOffset(x, y), Size = UDim2.fromOffset(w, h), BackgroundTransparency = 1, Text = s, TextSize = boy, TextColor3 = renk, Font = kalin and Enum.Font.GothamBold or Enum.Font.Gotham, TextXAlignment = Enum.TextXAlignment.Left, TextWrapped = true })
	end
	local DEGISEN, simdiki = {}, nil -- dil dugmesine basinca yeniden yazilanlar
	local function dilde(o, s) DEGISEN[#DEGISEN + 1] = { o, s }; o.Text = T(s); return o end
	local ad = yazi(24, 15, 240, 28, "Solstice", 19, KOPUK, true)
	-- logo: resim daha inmediyse (ilk acilis) yazi tek basina durur
	pcall(function()
		local yol = KLASOR .. "/isaret.png"
		if not isfile(yol) then return end
		koy("ImageLabel", kart, { Name = "Isaret", Position = UDim2.fromOffset(24, 16), Size = UDim2.fromOffset(26, 26), BackgroundTransparency = 1, Image = (getcustomasset or getsynasset)(yol) })
		ad.Position = UDim2.fromOffset(58, 15)
	end)
	dilde(yazi(24, 70, 360, 20, "", 15, KOPUK, true), SUNUCU ~= "" and "Keyini gir" or "Anahtarını gir")
	dilde(yazi(24, 90, 360, 16, "", 12, SOLUK), SUNUCU ~= "" and "Süresi dolana kadar bir daha sorulmaz." or "Bu bilgisayarda bir kez sorulur, sonra hatırlanır.")
	local kutu = koy("Frame", kart, { Position = UDim2.fromOffset(24, 116), Size = UDim2.fromOffset(268, 36), BackgroundColor3 = KUTU, BorderSizePixel = 0 })
	koy("UICorner", kutu, { CornerRadius = UDim.new(0, 12) })
	local giris = koy("TextBox", kutu, { Position = UDim2.fromOffset(12, 0), Size = UDim2.new(1, -24, 1, 0), BackgroundTransparency = 1, Text = "", PlaceholderText = SUNUCU ~= "" and "FH-XXXXX-XXXXX-XXXXX" or "FISCH-XXXX-XXXX-XXXX-XXXX", PlaceholderColor3 = rgb(110, 110, 118), TextColor3 = KOPUK, TextSize = 13, Font = Enum.Font.GothamMedium, ClearTextOnFocus = false, TextXAlignment = Enum.TextXAlignment.Left })
	local ac = koy("TextButton", kart, { Position = UDim2.fromOffset(302, 116), Size = UDim2.fromOffset(84, 36), BackgroundColor3 = KOPUK, BorderSizePixel = 0, Text = T("Aç"), TextSize = 14, TextColor3 = KOYU, Font = Enum.Font.GothamBold })
	koy("UICorner", ac, { CornerRadius = UDim.new(0, 12) })
	koy("UIGradient", ac, { Rotation = 90, Color = ColorSequence.new(rgb(255, 255, 255), rgb(222, 222, 226)) })
	dilde(ac, "Aç")
	local kapat = koy("TextButton", kart, { Position = UDim2.new(1, -40, 0, 12), Size = UDim2.fromOffset(28, 28), BackgroundTransparency = 1, Text = "×", TextSize = 20, TextColor3 = KOPUK, Font = Enum.Font.GothamBold })
	local not_ = yazi(24, 162, SUNUCU ~= "" and 268 or 362, 34, "", 12, rgb(242, 143, 134))
	local function de(s, ek) simdiki = { s, ek or "" }; not_.Text = T(s) .. simdiki[2] end
	de(neden or "")
	if SUNUCU ~= "" then
		if not neden then de("Keyin yoksa Key al'a bas, ücretsiz."); not_.TextColor3 = SOLUK end
		local al = koy("TextButton", kart, { Position = UDim2.fromOffset(302, 162), Size = UDim2.fromOffset(84, 32), BackgroundColor3 = rgb(38, 38, 42), BorderSizePixel = 0, Text = T("Key al"), TextSize = 13, TextColor3 = KOPUK, Font = Enum.Font.GothamBold })
		koy("UICorner", al, { CornerRadius = UDim.new(0, 11) })
		dilde(al, "Key al")
		local istiyor
		al.MouseButton1Click:Connect(function()
			if istiyor then return end
			istiyor = true
			not_.TextColor3 = SOLUK
			de("Bağlantın hazırlanıyor...")
			local yer, sebep = baglanti()
			local ok = not sebep and pcall(function() (setclipboard or toclipboard)(yer) end)
			if sebep then not_.TextColor3 = rgb(242, 143, 134); de(sebep)
			elseif ok then de("Bağlantı kopyalandı. Tarayıcına yapıştır, keyini al, buraya yapıştır.")
			else giris.Text = yer; de("Kutudaki adresi kopyala, tarayıcında aç.") end
			istiyor = false
		end)
	end
	-- dil: sag ustte, secili olan dolu durur. Secim script icinde de gecer
	local dil = koy("Frame", kart, { Name = "Dil", Position = UDim2.fromOffset(302, 14), Size = UDim2.fromOffset(62, 24), BackgroundColor3 = KUTU, BorderSizePixel = 0 })
	koy("UICorner", dil, { CornerRadius = UDim.new(0, 8) })
	local DL = {}
	local function dilYaz()
		for _, e in ipairs(DL) do
			local sec = INGILIZCE == e[2]
			e[1].BackgroundTransparency, e[1].TextColor3 = sec and 0.84 or 1, sec and KOPUK or SOLUK
		end
		for _, e in ipairs(DEGISEN) do e[1].Text = T(e[2]) end
		if simdiki then not_.Text = T(simdiki[1]) .. simdiki[2] end
	end
	for i, d in ipairs({ { "EN", true }, { "TR", false } }) do
		local b = koy("TextButton", dil, { Position = UDim2.fromOffset(i * 30 - 28, 2), Size = UDim2.fromOffset(28, 20), BackgroundColor3 = KOPUK, BorderSizePixel = 0, Text = d[1], TextSize = 11, TextColor3 = KOPUK, Font = Enum.Font.GothamBold })
		koy("UICorner", b, { CornerRadius = UDim.new(0, 6) })
		DL[i] = { b, d[2] }
		b.MouseButton1Click:Connect(function()
			INGILIZCE = d[2]
			yaz(KLASOR .. "/dil.json", d[2] and '{"dil":"en","sec":true}' or '{"dil":"tr","sec":true}')
			dilYaz()
		end)
	end
	dilYaz()
	local sonuc, mesgul
	local function dene()
		if mesgul or sonuc ~= nil then return end
		mesgul = true
		local k = sade(giris.Text)
		ret = nil
		if SUNUCU ~= "" and k ~= "" then not_.TextColor3 = SOLUK; de("Bakılıyor...") end
		if dogru(k, surum) then sonuc = k
		else
			not_.TextColor3 = rgb(242, 143, 134)
			de(k == "" and (SUNUCU ~= "" and "Önce keyini yaz." or "Önce anahtarını yaz.") or ret or SUNUCU ~= "" and "Bu key geçmiyor. Harfleri ve tireleri kontrol et." or "Bu anahtar geçmiyor. Harfleri ve tireleri kontrol et.")
			task.wait(0.6)
		end
		mesgul = false
	end
	ac.MouseButton1Click:Connect(dene)
	giris.FocusLost:Connect(function(enter) if enter then dene() end end)
	kapat.MouseButton1Click:Connect(function() if sonuc == nil then sonuc = false end end)
	ekran.Parent = pg
	while sonuc == nil and ekran.Parent do task.wait(0.1) end
	ekran:Destroy()
	return sonuc or nil
end
local anahtar = sade(oku(KLASOR .. "/anahtar.txt") or "")
if HAZIRLANAN and SUNUCU ~= "" and not (dogru(anahtar, surum) and yon) then -- key kutusu cikmaz: kimse acilmayacak oyun icin key almaya ugrasmasin
	if anahtar:sub(1, 3) == "FH-" and not cevap and not bitis then return hata(T(ret or "Key sunucusu cevap vermiyor. Birkaç dakika sonra tekrar dene.")) end -- key okunamadi: yoneticininki de olabilir
	return bildir("Solstice", HAZIRLANAN .. T(" daha hazır değil. Solstice şimdilik yalnız Fisch'te çalışıyor."))
end
if not dogru(anahtar, surum) then
	anahtar = sor(ret)
	if not anahtar then return end
	yaz(KLASOR .. "/anahtar.txt", anahtar)
end
if bitis and bitis > 0 then
	local sn = math.max(60, bitis - os.time() - fark)
	bildir("Solstice", T("Keyin ") .. (sn >= 172800 and sn // 86400 .. T(" gün") or sn >= 3600 and sn // 3600 .. T(" saat") or sn // 60 .. T(" dakika")) .. T(" daha geçerli"))
end

---------------- asil script
local function ac(paket)
	local v = ayir(paket)
	if not v or not dogru(anahtar, v) then return nil end
	local govde = paket:sub((paket:find("\n", 1, true) or 0) + 1)
	if #govde ~= v.boy then return nil end
	local s = coz(b64(govde), gizli, function() task.wait() end)
	return s:sub(1, 8) == "FISCHHUB" and s:sub(9) or nil
end
-- diskteki kopyanin ortasi bozulduysa cozulur ama derlenmez: o zaman paket yeniden indirilsin
local neden, son, bozuk -- son: derlenen son paket, bozuk: saglam inip de derlenmeyen paketin yapisi
local function derle(paket)
	local s = ac(paket)
	if not s then return nil end
	local f, e = loadstring(s, "=FischHub")
	neden = not f and tostring(e) or neden
	if f then son = paket else bozuk = ayir(paket).yapi end
	return f
end
-- En son sorunsuz acilan surum ayri durur: yeni surum acilirken cokerse o acilir, kullanici hub'siz kalmaz (26.12 5.2'de kalmisti)
local SAGLAM = KLASOR .. "/" .. ON .. "paket_saglam.txt"
local G = type(getgenv) == "function" and getgenv() or _G
-- Oyunun kitapligini okuyamayan executor icin hazir veri (veri.txt, ayni anahtarla sifreli). Yalniz script isteyince iner, bir kez; sonra diskten okunur.
if type(getgenv) == "function" then
	getgenv().FISCH_SITE = SUNUCU ~= "" and SUNUCU or nil -- anlik kisi sayisi (kod/core_sayac.lua)
	-- acik script keyin suresini buradan izler (kod/core_key.lua)
	getgenv().FISCH_KEY = SUNUCU ~= "" and {
		kalan = function() return bitis and bitis > 0 and bitis - os.time() - fark or nil end, -- saniye; nil: suresiz
		uzar = function() return uzar end,
		yon = function() return yon end,
		sor = function() -- "ok" (sure tazelendi), "hayir" ve sebebi, nil: sunucu cevap vermedi
			local eski, g = IZIN[surum.tuz], gizli
			IZIN[surum.tuz], cevap = nil, nil
			sunucudan(anahtar, surum)
			IZIN[surum.tuz], gizli = IZIN[surum.tuz] or eski, g
			return cevap, ret
		end,
		baglanti = baglanti,
	} or nil
	getgenv().FISCH_VERI_AL = function()
		local eski = oku(KLASOR .. "/veri.txt")
		local v, b = ayir(indir("veri_surum.txt")), ayir(eski)
		local p = b and (not v or v.ad == b.ad) and eski or nil
		if not p then
			bildir("Solstice", T("Oyun bilgisi indiriliyor, birkaç saniye sürer"))
			p = indir("veri.txt", 120)
		end
		local s = p and ac(p)
		if not s then error("veri paketi alinamadi", 0) end
		if p ~= eski then yaz(KLASOR .. "/veri.txt", p) end
		local f, neden = loadstring(s, "=FischVeri")
		if not f then error("veri paketi derlenmedi: " .. tostring(neden), 0) end
		return f()
	end
end
local guncel = yeni ~= nil and bende ~= nil and yeni.ad == bende.ad
local calistir = guncel and derle(eldeki) or nil
local function yenile(sinir, kez)
	local p = indir(ON .. "paket.txt", sinir, kez)
	local f = derle(p)
	if not f then return nil end
	local v = ayir(p)
	if bende and bende.ad ~= v.ad and bende.yapi ~= bozuk and not oku(SAGLAM) then yaz(SAGLAM, eldeki) end -- ustune yazilmadan: yeni surum cokerse donulecek yer kalsin
	yaz(PAKET, p)
	return f
end
local elde = bende and not guncel -- acilabilecek eski kopya var: uzun beklenmez, o acilir ve yenisini arkada kendisi indirir
if not calistir and yeni then
	bildir("Solstice", bende and T("Yeni sürüm indiriliyor") or T("İlk kurulum, dosyalar indiriliyor"))
	calistir = yenile(elde and 75 or 300, elde and 1 or 3)
end
if not calistir and not guncel then calistir = derle(eldeki) end -- internet yok: eldeki kopya
if not calistir then calistir = derle(oku(SAGLAM)) end
if not calistir and yeni and elde then calistir = yenile(300, 2) end -- eldeki kopya da acilmadi
if not calistir then return hata(neden and T("Derlenmedi: ") .. neden or T("Script indirilemedi. Birkaç dakika sonra tekrar dene.")) end

-- arayuz resimleri: yalniz eksik olanlar iner. Inmezse script yine calisir, cizim kullanir.
if dosya and makefolder then
	local liste, eksik, kalan = {}, {}, 0
	local function liste_mi(s) return s and s:find("^%s*[%w_]+%.png") and s or nil end -- "429: Too Many Requests" gibi sayfalar liste sanilmasin
	local function tam(s) return s and s:sub(2, 4) == "PNG" and s:sub(-12):find("IEND", 1, true) ~= nil end -- yarim inen resim yeniden iner
	local adlar = guncel and liste_mi(oku(KLASOR .. "/resimler.txt"))
	if not yeni then adlar = "" end -- internet cevap vermiyor: resimler de inmez, bosuna beklenmez
	if not adlar then
		adlar = liste_mi(indir("resimler.txt"))
		if adlar then yaz(KLASOR .. "/resimler.txt", adlar) else adlar = oku(KLASOR .. "/resimler.txt") or "" end
	end
	for a in adlar:gmatch("[%w_]+%.png") do liste[#liste + 1] = a end
	for _, a in ipairs(liste) do if not tam(oku(KLASOR .. "/" .. a)) then eksik[#eksik + 1] = a end end
	for i = 1, math.min(8, #eksik) do
		kalan = kalan + 1
		task.spawn(function()
			for j = i, #eksik, 8 do
				local r = indir("fisch_hub/" .. eksik[j])
				if tam(r) then yaz(KLASOR .. "/" .. eksik[j], r) end
			end
			kalan = kalan - 1
		end)
	end
	local t = os.clock()
	while kalan > 0 and os.clock() - t < 20 do task.wait(0.1) end
end

local function baslat(f) return xpcall(f, function(e) return tostring(e) .. "\n" .. debug.traceback() end) end
local simdiki, saglam = ayir(son), ayir(oku(SAGLAM))
local ESKIYLE = T("Yeni sürüm açılamadı, önceki sürümle açıldı. Düzeltmesi gelince kendisi yenilenir")
-- FISCH_BOZUK: acilan eski surum bu yapiyi "yeni surum" diye yeniden acmaya kalkmasin (core_update.lua)
G.FISCH_BOZUK = bozuk and simdiki and bozuk ~= simdiki.yapi and bozuk or nil
local tamam, sorun = baslat(calistir)
if tamam then
	if G.FISCH_BOZUK then yaz("FISCH_HATA.txt", "derlenmedi " .. G.FISCH_BOZUK .. ": " .. tostring(neden))
	elseif oku("FISCH_HATA.txt") then yaz("FISCH_HATA.txt", "") end -- dunku hata bugunku sanilmasin
	if simdiki and G.FISCH_ACIK == simdiki.yapi and not (saglam and saglam.ad == simdiki.ad) then yaz(SAGLAM, son) end -- FISCH_ACIK: menu sonuna kadar kuruldu
	if G.FISCH_BOZUK then bildir("Solstice", ESKIYLE) end
	return
end
hata(sorun)
if G.FISCH_ACIK and not (simdiki and G.FISCH_ACIK == simdiki.yapi) then return end -- saglam bir kopya zaten acik
if not (simdiki and saglam and saglam.ad ~= simdiki.ad) then return end
local f = derle(oku(SAGLAM))
if not f then return end
G.FISCH_BOZUK = simdiki.yapi
tamam, sorun = baslat(f)
if tamam then bildir("Solstice", ESKIYLE)
else yaz("FISCH_HATA.txt", oku("FISCH_HATA.txt") .. "\n\nonceki surum da acilmadi: " .. tostring(sorun)) end
