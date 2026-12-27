require('dotenv').config();
const express = require('express');
const cors = require('cors');
const TelegramBot = require('node-telegram-bot-api');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN;
const BALE_BOT_TOKEN = process.env.BALE_BOT_TOKEN || null; // اختیاری — اگر خالی باشد، ربات بله فقط غیرفعال می‌ماند
const RUBIKA_BOT_TOKEN = process.env.RUBIKA_BOT_TOKEN || null; // اختیاری — اگر خالی باشد، ربات روبیکا فقط غیرفعال می‌ماند

if (!BOT_TOKEN) {
  console.error('❌ BOT_TOKEN در فایل .env تنظیم نشده است.');
  process.exit(1);
}

/* ============================================================
 *  ذخیره‌سازی ساده روی فایل JSON
 *  users:     { "+989xxxxxxxxx": { chatId, username, firstName, linkedAt } }  ← لینک تلگرام
 *  baleUsers: { "+989xxxxxxxxx": { chatId, username, firstName, linkedAt } }  ← لینک بله
 *  otps:      { "+989xxxxxxxxx": { code, createdAt, expiresAt, attempts } }
 *  kv:        ذخیره‌سازی عمومی قدیمی که site.html فعلاً استفاده می‌کند
 *  accounts:  { "+989xxxxxxxxx": { ...حساب واقعی سایت با رمز هش‌شده... } }
 *  sessions:  { "<token>": { phone, createdAt, expiresAt } }
 * ============================================================ */
const DB_PATH = path.join(__dirname, 'data', 'db.json');

function loadDB() {
  try {
    const data = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
    data.kv = data.kv || {};
    data.accounts = data.accounts || {};
    data.sessions = data.sessions || {};
    data.adminCodes = data.adminCodes || {};
    data.baleUsers = data.baleUsers || {};
    data.pendingSignups = data.pendingSignups || {};
    data.rubikaUsers = data.rubikaUsers || {};
    return data;
  } catch (e) {
    return { users: {}, otps: {}, kv: {}, accounts: {}, sessions: {}, adminCodes: {}, baleUsers: {}, pendingSignups: {}, rubikaUsers: {} };
  }
}
function saveDB() {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}
const db = loadDB();

/* ============================================================
 *  نرمال‌سازی شماره تلفن
 *  ورودی‌های مختلف (09..., 9..., 0098..., +98...) را به فرمت +98xxxxxxxxxx تبدیل می‌کند
 * ============================================================ */
function normalizePhone(raw) {
  if (!raw) return null;
  let p = String(raw).trim().replace(/[\s()-]/g, '');
  if (/^00/.test(p)) p = '+' + p.slice(2);
  if (/^09\d{9}$/.test(p)) p = '+98' + p.slice(1);
  if (/^9\d{9}$/.test(p)) p = '+98' + p;
  if (!p.startsWith('+')) p = '+' + p;
  return p;
}

/* ============================================================
 *  سیستم احراز هویت واقعی (سمت سرور)
 *  از این به بعد «حساب کاربری واقعی سایت» (نه لینک تلگرام) این‌جا نگه
 *  داشته می‌شود: رمزها هرگز خام ذخیره نمی‌شوند، فقط هش+نمک آن‌ها.
 *  ورود موفق یک توکن تصادفی (session token) برمی‌گرداند که کلاینت باید
 *  در هدر  Authorization: Bearer <token>  برای درخواست‌های بعدی بفرستد.
 * ============================================================ */

function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}
function verifyPassword(password, salt, expectedHash) {
  const check = crypto.scryptSync(password, salt, 64).toString('hex');
  const a = Buffer.from(check, 'hex');
  const b = Buffer.from(expectedHash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // ۳۰ روز

function createSession(phone) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[token] = { phone, createdAt: Date.now(), expiresAt: Date.now() + SESSION_TTL_MS };
  saveDB();
  return token;
}
function getTokenFromReq(req) {
  const h = req.headers['authorization'];
  if (h && h.startsWith('Bearer ')) return h.slice(7).trim();
  return null;
}
function getSessionAccount(req) {
  const token = getTokenFromReq(req);
  if (!token) return null;
  const s = db.sessions[token];
  if (!s) return null;
  if (Date.now() > s.expiresAt) {
    delete db.sessions[token];
    saveDB();
    return null;
  }
  return db.accounts[s.phone] || null;
}
// اطلاعاتی که امن است برای کلاینت فرستاده شود (هیچ‌وقت salt/passwordHash فرستاده نمی‌شود)
function publicAccount(a) {
  return {
    id: a.id,
    firstName: a.firstName,
    lastName: a.lastName,
    username: a.username,
    phone: a.phone,
    role: a.role,
    avatarUrl: a.avatarUrl || null,
    banned: !!a.banned,
    createdAt: a.createdAt,
  };
}

function requireAuth(req, res, next) {
  const account = getSessionAccount(req);
  if (!account) return res.status(401).json({ ok: false, message: 'ابتدا وارد حساب خود شوید.' });
  if (account.banned) return res.status(403).json({ ok: false, message: 'این حساب مسدود شده است.' });
  req.account = account;
  next();
}
function requireRole(minRole) {
  const rank = { member: 0, admin: 1, owner: 2 };
  return (req, res, next) => {
    if (rank[req.account.role] < rank[minRole]) {
      return res.status(403).json({ ok: false, message: 'شما دسترسی لازم برای این بخش را ندارید.' });
    }
    next();
  };
}

const USERNAME_RE = /^[A-Za-z0-9_]+$/;
const PASSWORD_RE = /^[A-Za-z0-9_@.-]{8,16}$/;

function findAccountByUsername(username) {
  const target = String(username || '').toLowerCase();
  return Object.values(db.accounts).find((a) => a.username.toLowerCase() === target) || null;
}

function registerAccount({ firstName, lastName, username, phone, password, role, avatarUrl, req }) {
  if (!firstName || !lastName || !username || !phone || !password) {
    return { error: 'همه‌ی فیلدها را پر کنید.' };
  }
  if (!USERNAME_RE.test(username)) {
    return { error: 'نام کاربری فقط می‌تواند شامل حروف انگلیسی، عدد و _ باشد.' };
  }
  if (!/^\+[1-9]\d{7,14}$/.test(phone)) {
    return { error: 'شماره تلفن نامعتبر است.' };
  }
  if (!PASSWORD_RE.test(password) || !/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password)) {
    return { error: 'رمز عبور باید ۸ تا ۱۶ کاراکتر باشد و شامل حرف کوچک، حرف بزرگ و عدد باشد.' };
  }
  if (db.accounts[phone]) {
    return { error: 'حسابی با این شماره تلفن قبلاً ثبت‌نام کرده است.' };
  }
  if (findAccountByUsername(username)) {
    return { error: 'این نام کاربری قبلاً توسط شخص دیگری انتخاب شده است.' };
  }
  const { salt, hash } = hashPassword(password);
  const account = {
    id: 'u_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8),
    firstName,
    lastName,
    username,
    phone,
    salt,
    passwordHash: hash,
    role: role === 'admin' ? 'admin' : 'member',
    banned: false,
    avatarUrl: avatarUrl || null,
    createdAt: Date.now(),
    lastSeenAt: Date.now(),
    usernameHistory: [],
    avatarHistory: [],
    loginHistory: [
      { action: 'signup', ip: req.ip, userAgent: req.headers['user-agent'] || null, at: Date.now() },
    ],
  };
  db.accounts[phone] = account;
  saveDB();
  return { account };
}

/* ============================================================
 *  حساب Owner (از پیش ساخته‌شده، سمت سرور)
 * ============================================================ */
function ensureOwnerAccount() {
  const ownerPhone = normalizePhone('09965842364');
  const existing = db.accounts[ownerPhone];
  if (!existing) {
    const password = process.env.OWNER_PASSWORD;
    if (!password) {
      console.error('❌ OWNER_PASSWORD تنظیم نشده؛ حساب مالک ساخته نشد.');
      return;
    }
    const { salt, hash } = hashPassword(password);
    db.accounts[ownerPhone] = {
      id: 'owner',
      firstName: 'Abolfazl',
      lastName: 'Nikbakht',
      username: 'Owner',
      phone: ownerPhone,
      salt,
      passwordHash: hash,
      role: 'owner',
      banned: false,
      avatarUrl: null,
      createdAt: Date.now(),
      lastSeenAt: Date.now(),
      usernameHistory: [],
      avatarHistory: [],
      loginHistory: [],
    };
    saveDB();
  } else if (existing.role !== 'owner') {
    existing.role = 'owner';
    saveDB();
  }
}

// اگه یه chatId قبلاً تو یکی از این نقشه‌ها (تلگرام/بله/روبیکا) لینک شده
// باشه، شماره‌ی متناظرش رو برمی‌گردونه؛ وگرنه null.
function findPhoneByChatId(usersMap, chatId) {
  for (const phone in usersMap) {
    if (usersMap[phone].chatId === chatId) return phone;
  }
  return null;
}

/* ============================================================
 *  ربات تلگرام (polling — نیازی به دامنه/وبهوک ندارد)
 * ============================================================ */
const bot = new TelegramBot(BOT_TOKEN, { polling: true });

bot.onText(/\/start/, (msg) => {
  const chatId = msg.chat.id;
  const already = findPhoneByChatId(db.users, chatId);
  if (already) {
    bot.sendMessage(chatId, `ℹ️ شماره‌ی شما قبلاً تایید شده است: ${already}\nنیازی به ارسال دوباره نیست؛ می‌توانید در سایت از همین شماره برای دریافت کد استفاده کنید.`);
    return;
  }
  bot.sendMessage(
    chatId,
    'سلام 👋\n' +
      'برای دریافت کد تایید سایت Matchday Live، لازم است شماره تلفن خودتان را با من به اشتراک بگذارید.\n\n' +
      '⚠️ فقط شماره‌ی خودتان را ارسال کنید؛ شماره‌ای که در سایت ثبت کرده‌اید باید با همین شماره یکی باشد.',
    {
      reply_markup: {
        keyboard: [[{ text: '📱 اشتراک‌گذاری شماره تلفن', request_contact: true }]],
        resize_keyboard: true,
        one_time_keyboard: true,
      },
    }
  );
});

bot.on('contact', (msg) => {
  const chatId = msg.chat.id;
  const contact = msg.contact;

  // جلوگیری از ارسال شماره‌ی شخص دیگر از طریق گیره (📎) → Contact.
  // وقتی کسی یک مخاطب ساده از دفترچه تلفنش می‌فرستد (نه با دکمه‌ی
  // «اشتراک‌گذاری شماره‌ی من»)، معمولاً contact.user_id اصلاً وجود ندارد؛
  // چک قبلی فقط زمانی رد می‌کرد که user_id موجود و متفاوت باشد، پس این
  // حالت (که user_id خالیه) از زیرش رد می‌شد و امکان ثبت شماره‌ی هرکسی
  // وجود داشت. الان فقط وقتی قبول می‌کنیم که تلگرام تایید کند این مخاطب
  // دقیقاً حساب خود فرستنده است.
  if (!contact.user_id || contact.user_id !== msg.from.id) {
    bot.sendMessage(
      chatId,
      '❌ این شماره تایید نشد. لطفاً حتماً از دکمه‌ی «📱 اشتراک‌گذاری شماره تلفن» که خود ربات نشان می‌دهد استفاده کنید، نه ارسال دستیِ یک مخاطب از دفترچه تلفن.',
      {
        reply_markup: {
          keyboard: [[{ text: '📱 اشتراک‌گذاری شماره تلفن', request_contact: true }]],
          resize_keyboard: true,
          one_time_keyboard: true,
        },
      }
    );
    return;
  }

  const phone = normalizePhone(contact.phone_number);
  if (!phone) {
    bot.sendMessage(chatId, '❌ شماره نامعتبر است. لطفاً دوباره تلاش کنید.');
    return;
  }

  db.users[phone] = {
    chatId,
    username: msg.from.username || null,
    firstName: msg.from.first_name || null,
    linkedAt: Date.now(),
  };
  saveDB();

  bot.sendMessage(
    chatId,
    `✅ شماره ${phone} با موفقیت به این حساب تلگرام متصل شد.\n` +
      'حالا می‌توانید در سایت با همین شماره ثبت‌نام/ورود کنید و کد تایید را همین‌جا از من دریافت کنید.',
    { reply_markup: { remove_keyboard: true } }
  );
});

bot.on('polling_error', (err) => console.error('Polling error:', err.message));

/* ============================================================
 *  ربات بله (Bale)
 *  API بله دقیقاً همون ساختار API تلگرام رو کپی کرده، فقط آدرس پایه فرق
 *  می‌کنه: https://tapi.bale.ai/bot<TOKEN>/<METHOD>  به‌جای api.telegram.org
 *  چون کتابخونه‌ی node-telegram-bot-api فقط به دامنه‌ی تلگرام وصل می‌شه،
 *  اینجا مستقیماً با ماژول https درخواست می‌زنیم (بدون نیاز به پکیج جدید).
 * ============================================================ */
function baleApiCall(method, params) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(params || {});
    const req = https.request(
      {
        hostname: 'tapi.bale.ai',
        path: `/bot${BALE_BOT_TOKEN}/${method}`,
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => {
          try {
            resolve(JSON.parse(body));
          } catch (e) {
            reject(new Error('پاسخ نامعتبر از بله: ' + body.slice(0, 200)));
          }
        });
      }
    );
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

const BALE_CONTACT_KEYBOARD = {
  keyboard: [[{ text: '📱 اشتراک‌گذاری شماره تلفن', request_contact: true }]],
  resize_keyboard: true,
  one_time_keyboard: true,
};

async function handleBaleUpdate(update) {
  const msg = update.message;
  if (!msg || !msg.chat) return;
  const chatId = msg.chat.id;

  if (msg.text && msg.text.trim() === '/start') {
    const already = findPhoneByChatId(db.baleUsers, chatId);
    if (already) {
      await baleApiCall('sendMessage', {
        chat_id: chatId,
        text: `ℹ️ شماره‌ی شما قبلاً تایید شده است: ${already}\nنیازی به ارسال دوباره نیست؛ می‌توانید در سایت از همین شماره برای دریافت کد استفاده کنید.`,
      }).catch(() => {});
      return;
    }
    await baleApiCall('sendMessage', {
      chat_id: chatId,
      text:
        'سلام 👋\n' +
        'برای دریافت کد تایید سایت Matchday Live، لازم است شماره تلفن خودتان را با من به اشتراک بگذارید.\n\n' +
        '⚠️ فقط شماره‌ی خودتان را ارسال کنید؛ شماره‌ای که در سایت ثبت کرده‌اید باید با همین شماره یکی باشد.',
      reply_markup: BALE_CONTACT_KEYBOARD,
    }).catch((e) => console.error('Bale sendMessage error:', e.message));
    return;
  }

  if (msg.contact) {
    const contact = msg.contact;
    // همون قانون امنیتی تلگرام: فقط وقتی قبول می‌کنیم که پیام‌رسان تایید
    // کند این مخاطب دقیقاً حساب خود فرستنده است، نه یک مخاطب دستی از دفترچه.
    if (!contact.user_id || !msg.from || contact.user_id !== msg.from.id) {
      await baleApiCall('sendMessage', {
        chat_id: chatId,
        text: '❌ این شماره تایید نشد. لطفاً حتماً از دکمه‌ی «📱 اشتراک‌گذاری شماره تلفن» استفاده کنید.',
        reply_markup: BALE_CONTACT_KEYBOARD,
      }).catch(() => {});
      return;
    }

    const phone = normalizePhone(contact.phone_number);
    if (!phone) {
      await baleApiCall('sendMessage', { chat_id: chatId, text: '❌ شماره نامعتبر است. لطفاً دوباره تلاش کنید.' }).catch(() => {});
      return;
    }

    db.baleUsers[phone] = {
      chatId,
      username: (msg.from && msg.from.username) || null,
      firstName: (msg.from && msg.from.first_name) || null,
      linkedAt: Date.now(),
    };
    saveDB();

    await baleApiCall('sendMessage', {
      chat_id: chatId,
      text:
        `✅ شماره ${phone} با موفقیت به این حساب بله متصل شد.\n` +
        'حالا می‌توانید در سایت با همین شماره ثبت‌نام/ورود کنید و کد تایید را از روش «بله» دریافت کنید.',
      reply_markup: { remove_keyboard: true },
    }).catch(() => {});
  }
}

let baleUpdateOffset = 0;
async function baleGetUpdatesLoop() {
  if (!BALE_BOT_TOKEN) return;
  try {
    const result = await baleApiCall('getUpdates', { offset: baleUpdateOffset, timeout: 25 });
    if (result && result.ok && Array.isArray(result.result)) {
      for (const update of result.result) {
        baleUpdateOffset = update.update_id + 1;
        await handleBaleUpdate(update);
      }
    }
  } catch (e) {
    console.error('Bale polling error:', e.message);
  }
  setTimeout(baleGetUpdatesLoop, 1000);
}

if (BALE_BOT_TOKEN) {
  baleApiCall('getMe')
    .then((r) => {
      if (r && r.ok) console.log(`✅ ربات بله متصل شد: @${r.result.username}`);
      else console.error('❌ توکن ربات بله معتبر نیست:', JSON.stringify(r));
    })
    .catch((e) => console.error('❌ اتصال به ربات بله ناموفق بود:', e.message));
  baleGetUpdatesLoop();
} else {
  console.log('ℹ️ BALE_BOT_TOKEN تنظیم نشده — روش «بله» برای دریافت کد غیرفعال می‌ماند.');
}

/* ============================================================
 *  ربات روبیکا (Rubika)
 *  ⚠️ توجه: مستندات رسمی API روبیکا (rubika.ir/botapi) دسترسی خودکار به
 *  صفحاتش را برای من مسدود کرده بود، پس این بخش بر پایه‌ی همون چیزی نوشته
 *  شده که تو نتایج جستجو دیدم (آدرس پایه: https://botapi.rubika.ir/v3/{token}/{method}،
 *  با POST و بدنه‌ی JSON — دقیقاً مثل الگوی متدهای بله/تلگرام).
 *  حالا دقیقاً مثل بله از کیبورد با دکمه‌ی «اشتراک‌گذاری شماره» استفاده
 *  می‌کند (نه ارسال متنی شماره) و همون چک امنیتی contact.user_id را دارد.
 *  ⚠️ چون نتونستم این رو زنده تست کنم، اگه بعد از تست واقعی دیدی نام
 *  فیلدهای پیام/مخاطب (مثلاً msg.contact یا ساختار کیبورد) با روبیکای
 *  واقعی فرق داره، بگو تا دقیقش کنم.
 * ============================================================ */
function rubikaApiCall(method, params) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(params || {});
    const req = https.request(
      {
        hostname: 'botapi.rubika.ir',
        path: `/v3/${RUBIKA_BOT_TOKEN}/${method}`,
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => {
          try {
            resolve(JSON.parse(body));
          } catch (e) {
            reject(new Error('پاسخ نامعتبر از روبیکا: ' + body.slice(0, 200)));
          }
        });
      }
    );
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

const RUBIKA_CONTACT_KEYBOARD = {
  keyboard: [[{ text: '📱 اشتراک‌گذاری شماره تلفن', request_contact: true }]],
  resize_keyboard: true,
  one_time_keyboard: true,
};

async function handleRubikaUpdate(update) {
  const msg = update.new_message || update.message || update;
  if (!msg) return;
  const chatId = msg.chat_id || update.chat_id || msg.object_guid;
  if (!chatId) return;

  const text = String(msg.text || '').trim();
  if (text === '/start' || text.toLowerCase() === 'start' || text === 'شروع') {
    const already = findPhoneByChatId(db.rubikaUsers, chatId);
    if (already) {
      await rubikaApiCall('sendMessage', {
        chat_id: chatId,
        text: `ℹ️ شماره‌ی شما قبلاً ثبت شده است: ${already}\nهمین شماره را در سایت وارد کنید تا کد بگیرید.`,
      }).catch((e) => console.error('Rubika sendMessage error:', e.message));
      return;
    }
    await rubikaApiCall('sendMessage', {
      chat_id: chatId,
      text:
        'سلام 👋\n' +
        'برای دریافت کد تایید سایت Matchday Live، لازم است شماره تلفن خودتان را با من به اشتراک بگذارید.\n\n' +
        '⚠️ فقط شماره‌ی خودتان را ارسال کنید؛ شماره‌ای که در سایت ثبت کرده‌اید باید با همین شماره یکی باشد.',
      reply_markup: RUBIKA_CONTACT_KEYBOARD,
    }).catch((e) => console.error('Rubika sendMessage error:', e.message));
    return;
  }

  if (msg.contact) {
    const contact = msg.contact;
    // همون قانون امنیتی تلگرام/بله: فقط وقتی قبول می‌کنیم که پیام‌رسان
    // تایید کند این مخاطب دقیقاً حساب خود فرستنده است — نه یک مخاطب
    // دستی که از گیره/سنجاق پیوست شده باشد.
    if (!contact.user_id || !msg.from || contact.user_id !== msg.from.id) {
      await rubikaApiCall('sendMessage', {
        chat_id: chatId,
        text: '❌ این شماره تایید نشد. لطفاً حتماً از دکمه‌ی «📱 اشتراک‌گذاری شماره تلفن» استفاده کنید، نه ارسال دستیِ یک مخاطب از سنجاق.',
        reply_markup: RUBIKA_CONTACT_KEYBOARD,
      }).catch(() => {});
      return;
    }

    const phone = normalizePhone(contact.phone_number);
    if (!phone) {
      await rubikaApiCall('sendMessage', { chat_id: chatId, text: '❌ شماره نامعتبر است. لطفاً دوباره تلاش کنید.' }).catch(() => {});
      return;
    }

    db.rubikaUsers[phone] = {
      chatId,
      username: (msg.from && msg.from.username) || null,
      firstName: (msg.from && msg.from.first_name) || null,
      linkedAt: Date.now(),
    };
    saveDB();

    await rubikaApiCall('sendMessage', {
      chat_id: chatId,
      text:
        `✅ شماره ${phone} با موفقیت به این حساب روبیکا متصل شد.\n` +
        'حالا می‌توانید در سایت با همین شماره ثبت‌نام/ورود کنید و کد تایید را از روش «روبیکا» دریافت کنید.',
      reply_markup: { remove_keyboard: true },
    }).catch(() => {});
  }
}

let rubikaOffsetId = null;
async function rubikaGetUpdatesLoop() {
  if (!RUBIKA_BOT_TOKEN) return;
  try {
    const params = { limit: 20 };
    if (rubikaOffsetId) params.offset_id = rubikaOffsetId;
    const result = await rubikaApiCall('getUpdates', params);
    const updates = (result && result.data && result.data.updates) || (result && result.updates) || [];
    for (const update of updates) {
      await handleRubikaUpdate(update);
    }
    const nextOffset =
      (result && result.data && result.data.next_offset_id) ||
      (updates.length ? updates[updates.length - 1].update_id : null);
    if (nextOffset) rubikaOffsetId = nextOffset;
  } catch (e) {
    console.error('Rubika polling error:', e.message);
  }
  setTimeout(rubikaGetUpdatesLoop, 2000);
}

if (RUBIKA_BOT_TOKEN) {
  rubikaApiCall('getMe')
    .then((r) => console.log('✅ تلاش برای اتصال به ربات روبیکا انجام شد. پاسخ:', JSON.stringify(r).slice(0, 200)))
    .catch((e) => console.error('❌ اتصال به ربات روبیکا ناموفق بود:', e.message));
  rubikaGetUpdatesLoop();
} else {
  console.log('ℹ️ RUBIKA_BOT_TOKEN تنظیم نشده — روش «روبیکا» برای دریافت کد غیرفعال می‌ماند.');
}

/* ============================================================
 *  HTTP API — دقیقاً همان قراردادی که سایت انتظار دارد:
 *    POST /api/otp/send   { phone }
 *    POST /api/otp/verify { phone, code }
 * ============================================================ */
const app = express();
app.use(cors());
// پیش‌فرض اکسپرس برای بدنه‌ی JSON فقط ۱۰۰ کیلوبایته. چون پست‌های خبری
// عکس (به‌صورت data-URL/base64) داخل خودشون دارن، به‌محض اینکه چند پست
// جمع بشه، درخواست ذخیره‌سازی (/api/kv/set) از این سقف رد می‌شه و اکسپرس
// بی‌سروصدا با خطای 413 آن را رد می‌کند؛ نتیجه این می‌شود که پست تازه‌
// منتشرشده در مرورگر آن لحظه دیده می‌شود ولی چون واقعاً ذخیره نشده، با
// رفرش دوره‌ای بعدی (هر ۲.۵ ثانیه) دوباره از سرور خوانده می‌شود و انگار
// «ناپدید» می‌شود. با افزایش این سقف مشکل حل می‌شود.
app.use(express.json({ limit: '25mb' }));

// Serve site.html itself, so the browser talks to /api/otp/... on the same
// origin instead of the site being opened as a local file:// page (which
// breaks the fetch() calls and shows "OTP could not be sent").
// فقط site.html سرو می‌شود؛ بقیه‌ی فایل‌ها (کد و دیتابیس) در دسترس نیستند.
app.get(['/', '/site.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'site.html'));
});

/* ---------------------------------------------------------------
 * مسیرهای احراز هویت واقعی (signup/login/logout/me) — اینجا چون به
 * app نیاز دارند و app چند خط بالاتر همین‌جا تعریف شده است.
 * --------------------------------------------------------------- */
app.post('/api/auth/check-admin-code', (req, res) => {
  const code = String(req.body.code || '').trim();
  const entry = code ? db.adminCodes[code] : null;
  if (!entry) return res.json({ ok: false, message: 'کد مدیر نامعتبر است.' });
  if (entry.usedBy) return res.json({ ok: false, message: 'این کد مدیر قبلاً استفاده شده است.' });
  res.json({ ok: true });
});

const signupTokens = new Map(); // token -> { phone, expiresAt }
const SIGNUP_TOKEN_TTL_MS = 30 * 60 * 1000;
// عکس پروفایل فقط باید data-URL تصویر باشد (جلوگیری از تزریق کد در صفحه)
function isSafeAvatar(v) {
  return !v || (typeof v === 'string' && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(v));
}

app.post('/api/auth/signup', (req, res) => {
  const { firstName, lastName, username, password, avatarUrl, role, adminCode } = req.body || {};
  const phone = normalizePhone(req.body.phone);
  const wantsAdmin = role === 'admin';

  const proof = signupTokens.get(String(req.body.otpToken || ''));
  if (!proof || proof.phone !== phone || Date.now() > proof.expiresAt) {
    return res.status(400).json({ ok: false, message: 'شماره تایید نشده است. دوباره کد بگیرید.' });
  }
  if (!isSafeAvatar(avatarUrl)) return res.status(400).json({ ok: false, message: 'عکس نامعتبر است.' });

  if (wantsAdmin) {
    const code = String(adminCode || '').trim();
    const entry = code ? db.adminCodes[code] : null;
    if (!entry) return res.status(400).json({ ok: false, message: 'کد مدیر نامعتبر است.' });
    if (entry.usedBy) return res.status(400).json({ ok: false, message: 'این کد مدیر قبلاً استفاده شده و منقضی شده است.' });
  }

  const result = registerAccount({
    firstName, lastName, username, phone, password,
    role: wantsAdmin ? 'admin' : 'member', avatarUrl, req,
  });
  if (result.error) return res.status(400).json({ ok: false, message: result.error });

  if (wantsAdmin) {
    const code = String(adminCode).trim();
    db.adminCodes[code].usedBy = {
      phone: result.account.phone,
      username: result.account.username,
      firstName: result.account.firstName,
      lastName: result.account.lastName,
      at: Date.now(),
    };
  }
  // دیگر «در انتظار کد» نیست — حساب واقعی ساخته شد، پس از پنل Owner حذف شود.
  delete db.pendingSignups[phone];
  signupTokens.delete(req.body.otpToken);
  saveDB();

  const token = createSession(result.account.phone);
  res.json({ ok: true, token, account: publicAccount(result.account) });
});

// وقتی کاربر فرم ثبت‌نام را کامل کرد و به صفحه‌ی وارد کردن کد رسید، این
// مسیر صدا زده می‌شود تا مالک بتواند از پنل «کلید رمزهای عبور» ببیند چه
// کسی الان منتظر کد است (چه هنوز حساب واقعی ساخته نشده باشد).
app.post('/api/auth/pending-signup', (req, res) => {
  const { firstName, lastName, username, role } = req.body || {};
  const phone = normalizePhone(req.body.phone);
  if (!phone) return res.status(400).json({ ok: false, message: 'شماره نامعتبر است.' });
  db.pendingSignups[phone] = {
    phone, firstName: firstName || '', lastName: lastName || '', username: username || '',
    role: role === 'admin' ? 'admin' : 'member',
    createdAt: Date.now(),
  };
  saveDB();
  res.json({ ok: true });
});

app.post('/api/auth/login', (req, res) => {
  const { identifier, password } = req.body || {};
  if (!identifier || !password) return res.status(400).json({ ok: false, message: 'شماره/نام کاربری و رمز عبور را وارد کنید.' });
  const asPhone = normalizePhone(identifier);
  let account = (asPhone && db.accounts[asPhone]) || findAccountByUsername(identifier);
  if (!account) return res.status(400).json({ ok: false, message: 'این شماره تلفن یا نام کاربری تاکنون ثبت‌نام نکرده است.' });
  if (!verifyPassword(password, account.salt, account.passwordHash)) {
    return res.status(400).json({ ok: false, message: 'رمز عبور اشتباه است.' });
  }
  if (account.banned) return res.status(403).json({ ok: false, message: 'این حساب مسدود شده است.' });
  account.loginHistory = account.loginHistory || [];
  account.loginHistory.push({ action: 'login', ip: req.ip, userAgent: req.headers['user-agent'] || null, at: Date.now() });
  if (account.loginHistory.length > 50) account.loginHistory = account.loginHistory.slice(-50);
  saveDB();
  const token = createSession(account.phone);
  res.json({ ok: true, token, account: publicAccount(account) });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  const token = getTokenFromReq(req);
  if (token) {
    delete db.sessions[token];
    saveDB();
  }
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ ok: true, account: publicAccount(req.account) });
});

app.get('/api/auth/check-username', (req, res) => {
  const available = !findAccountByUsername(req.query.username || '');
  res.json({ ok: true, available });
});

app.get('/api/auth/check-phone', (req, res) => {
  const phone = normalizePhone(req.query.phone);
  res.json({ ok: true, available: !(phone && db.accounts[phone]) });
});

app.patch('/api/auth/profile', requireAuth, (req, res) => {
  const acc = req.account;
  const { firstName, lastName, username } = req.body || {};
  if (username && username !== acc.username) {
    if (!USERNAME_RE.test(username)) {
      return res.status(400).json({ ok: false, message: 'نام کاربری فقط می‌تواند شامل حروف انگلیسی، عدد و _ باشد.' });
    }
    if (findAccountByUsername(username)) {
      return res.status(400).json({ ok: false, message: 'این نام کاربری قبلاً توسط شخص دیگری انتخاب شده است.' });
    }
    acc.usernameHistory = acc.usernameHistory || [];
    acc.usernameHistory.push({ old: acc.username, new: username, at: Date.now() });
    acc.username = username;
  }
  if ((firstName && firstName !== acc.firstName) || (lastName && lastName !== acc.lastName)) {
    acc.nameHistory = acc.nameHistory || [];
    acc.nameHistory.push({
      oldFirst: acc.firstName, oldLast: acc.lastName,
      newFirst: firstName || acc.firstName, newLast: lastName || acc.lastName,
      at: Date.now(),
    });
  }
  if (firstName) acc.firstName = firstName;
  if (lastName) acc.lastName = lastName;
  saveDB();
  res.json({ ok: true, account: publicAccount(acc) });
});

app.post('/api/auth/avatar', requireAuth, (req, res) => {
  const acc = req.account;
  const { avatarUrl } = req.body || {};
  if (!isSafeAvatar(avatarUrl)) return res.status(400).json({ ok: false, message: 'عکس نامعتبر است.' });
  acc.avatarHistory = acc.avatarHistory || [];
  acc.avatarHistory.push({ at: Date.now(), action: avatarUrl ? 'changed' : 'removed' });
  if (acc.avatarHistory.length > 50) acc.avatarHistory = acc.avatarHistory.slice(-50);
  acc.avatarUrl = avatarUrl || null;
  saveDB();
  res.json({ ok: true, account: publicAccount(acc) });
});

// «آنلاین/آفلاین»: کلاینت هر حدود ۲۰ ثانیه یک‌بار این را صدا می‌زند تا
// lastSeenAt به‌روزرسانی شود. کسی که آخرین ضربان (heartbeat) او بیش از یک
// دقیقه پیش بوده، «آفلاین» در نظر گرفته می‌شود.
app.post('/api/auth/heartbeat', requireAuth, (req, res) => {
  req.account.lastSeenAt = Date.now();
  saveDB();
  // با برگرداندن خود حساب، کلاینت می‌تواند اگر مالک نقش/وضعیت او را عوض
  // کرده (ترفیع/تنزل/مسدودی)، بدون نیاز به خروج و ورود دوباره متوجه شود.
  res.json({ ok: true, account: publicAccount(req.account) });
});

// حذف کامل حساب توسط خود شخص (نه فقط خروج) — بعد از این، همان شماره
// می‌تواند دوباره از صفر ثبت‌نام کند.
app.delete('/api/auth/account', requireAuth, (req, res) => {
  const phone = req.account.phone;
  delete db.accounts[phone];
  Object.keys(db.sessions).forEach((token) => {
    if (db.sessions[token].phone === phone) delete db.sessions[token];
  });
  saveDB();
  res.json({ ok: true });
});

// لیست عمومیِ مدیران — همه (حتی اعضای عادی) باید بتوانند ببینند چه کسانی
// مدیر هستند؛ فقط اطلاعات غیرحساس (بدون شماره تلفن) برمی‌گردد.
app.get('/api/public/admins', (req, res) => {
  const list = Object.values(db.accounts)
    .filter((a) => a.role === 'admin' || a.role === 'owner')
    .map((a) => ({
      username: a.username,
      firstName: a.firstName,
      lastName: a.lastName,
      avatarUrl: a.avatarUrl || null,
      role: a.role,
      online: !!a.lastSeenAt && Date.now() - a.lastSeenAt < 60000,
    }))
    .sort((a, b) => (a.role === 'owner' ? -1 : b.role === 'owner' ? 1 : 0));
  res.json({ ok: true, admins: list });
});

// پنل مدیریت مالک: لیست کامل اعضا یا مدیران با شماره تلفن، وضعیت آنلاین و
// وضعیت مسدودی.
app.get('/api/owner/accounts', requireAuth, requireRole('owner'), (req, res) => {
  const role = req.query.role === 'admin' ? 'admin' : 'member';
  const list = Object.values(db.accounts)
    .filter((a) => a.role === role)
    .map((a) => ({
      phone: a.phone,
      username: a.username,
      firstName: a.firstName,
      lastName: a.lastName,
      avatarUrl: a.avatarUrl || null,
      banned: !!a.banned,
      online: !!a.lastSeenAt && Date.now() - a.lastSeenAt < 60000,
      lastSeenAt: a.lastSeenAt || null,
      createdAt: a.createdAt,
    }))
    .sort((a, b) => b.createdAt - a.createdAt);
  res.json({ ok: true, accounts: list });
});

// عملیات مالک روی یک حساب: مسدود/رفع‌مسدودی، ترفیع به مدیر، تنزل به عضو.
// هرگز روی خودِ مالک قابل اجرا نیست.
app.post('/api/owner/accounts/:phone/action', requireAuth, requireRole('owner'), (req, res) => {
  const targetPhone = normalizePhone(req.params.phone);
  const target = db.accounts[targetPhone];
  if (!target) return res.status(404).json({ ok: false, message: 'حساب یافت نشد.' });
  if (target.role === 'owner') return res.status(403).json({ ok: false, message: 'روی حساب مالک این کار ممکن نیست.' });

  const action = req.body && req.body.action;
  if (action === 'ban') {
    target.banned = true;
    // نشست‌های فعال او را هم باطل می‌کنیم تا مسدودی فوری اثر کند.
    Object.keys(db.sessions).forEach((token) => {
      if (db.sessions[token].phone === targetPhone) delete db.sessions[token];
    });
  } else if (action === 'unban') {
    target.banned = false;
  } else if (action === 'promote' && target.role === 'member') {
    target.role = 'admin';
  } else if (action === 'demote' && target.role === 'admin') {
    target.role = 'member';
  } else {
    return res.status(400).json({ ok: false, message: 'عملیات نامعتبر است.' });
  }
  saveDB();
  res.json({ ok: true, account: publicAccount(target) });
});

// جزئیات کامل یک حساب برای مالک: آی‌پی/دستگاه هر ورود، و تاریخچه‌ی تغییر
// نام، یوزرنیم و عکس پروفایل.
app.get('/api/owner/accounts/:phone/details', requireAuth, requireRole('owner'), (req, res) => {
  const targetPhone = normalizePhone(req.params.phone);
  const target = db.accounts[targetPhone];
  if (!target) return res.status(404).json({ ok: false, message: 'حساب یافت نشد.' });
  res.json({
    ok: true,
    account: publicAccount(target),
    loginHistory: (target.loginHistory || []).slice().reverse(),
    usernameHistory: (target.usernameHistory || []).slice().reverse(),
    nameHistory: (target.nameHistory || []).slice().reverse(),
    avatarHistory: (target.avatarHistory || []).slice().reverse(),
  });
});

ensureOwnerAccount();

/* ---------------------------------------------------------------
 * ذخیره‌سازی مشترک ساده (کلید-مقدار) — جایگزین window.storage(shared:true)
 * ذخیره در همان data/db.json تحت کلید kv
 * --------------------------------------------------------------- */
// کسی که لایو را شروع کرده، تا پایان آن تنها کنترل‌کننده است. اگر بیش از
// ۲ دقیقه از او خبری نباشد، قفل آزاد می‌شود تا لایو برای همیشه گیر نکند.
const LIVE_LOCK_TIMEOUT_MS = 2 * 60 * 1000;
function liveLockHolder() {
  const m = db.kv.match;
  if (!m || m.status !== 'live' || !m.broadcasterId) return null;
  const a = Object.values(db.accounts).find((x) => x.id === m.broadcasterId);
  return a && !a.banned && Date.now() - a.lastSeenAt < LIVE_LOCK_TIMEOUT_MS ? a : null;
}

const KV_KEYS = ['newsPosts', 'match', 'history'];
// لیست قدیمی «users» شماره‌ی همه را عمومی می‌کرد؛ دیگر استفاده نمی‌شود.
if (db.kv.users) {
  delete db.kv.users;
  saveDB();
}

app.get('/api/kv/get', (req, res) => {
  const key = req.query.key;
  if (!KV_KEYS.includes(key)) return res.status(400).json({ ok: false, message: 'key نامعتبر است.' });
  let value = db.kv && db.kv[key] !== undefined ? db.kv[key] : null;
  if (key === 'match' && value && value.broadcasterId && !liveLockHolder()) {
    value = { ...value, broadcasterId: null };
  }
  res.json({ ok: true, value });
});

app.post('/api/kv/set', (req, res) => {
  const { key, value } = req.body || {};
  if (!KV_KEYS.includes(key)) return res.status(400).json({ ok: false, message: 'key نامعتبر است.' });
  const writer = getSessionAccount(req);
  if (!writer || writer.banned || writer.role === 'member') {
    return res.status(403).json({ ok: false, message: 'دسترسی ندارید.' });
  }
  db.kv = db.kv || {};
  if (key === 'match') {
    const account = getSessionAccount(req);
    if (!account || account.banned || account.role === 'member' || !value) {
      return res.status(403).json({ ok: false, message: 'دسترسی ندارید.' });
    }
    const holder = liveLockHolder();
    if (holder && holder.id !== account.id) {
      return res.status(403).json({ ok: false, message: 'کنترل لایو در دست مدیر دیگری است.' });
    }
    const current = db.kv.match;
    if (value.status === 'live') {
      // شناسه را فقط سرور تعیین می‌کند
      const running = current && current.status === 'live' && current.broadcasterId;
      value.broadcasterId = running ? current.broadcasterId : account.id;
      value.broadcasterName = running ? current.broadcasterName : account.username;
      account.lastSeenAt = Date.now();
    } else {
      delete value.broadcasterId;
      delete value.broadcasterName;
    }
  }
  db.kv[key] = value;
  saveDB();
  res.json({ ok: true });
});

const RESEND_COOLDOWN_MS = 60 * 1000; // حداقل فاصله بین دو درخواست کد برای یک شماره
const OTP_TTL_MS = 2 * 60 * 1000; // اعتبار کد: ۲ دقیقه
const MAX_ATTEMPTS = 5; // حداکثر تلاش اشتباه برای هر کد

function genCode() {
  return String(Math.floor(100000 + Math.random() * 900000)); // کد ۶ رقمی
}

/* ---------------------------------------------------------------
 * API های مخصوص Owner
 * الان با requireAuth + requireRole('owner') واقعاً قفل هستند — یعنی
 * فقط کسی که با توکن معتبرِ حساب Owner وارد شده می‌تواند این مسیرها را
 * صدا بزند، نه هر کسی که آدرس سرور را بداند.
 * --------------------------------------------------------------- */
// «کلید رمزهای عبور»: کسانی که الان وسط مسیر ثبت‌نامن و منتظر کد هستند —
// نه کسانی که قبلاً حساب کامل ساخته‌اند. اگر شماره‌شان در تلگرام یا بله هم
// لینک شده باشد، مشخصات همان پیام‌رسان‌ها هم زیرش برمی‌گردد.
const PENDING_SIGNUP_TTL_MS = 60 * 60 * 1000; // بعد از ۱ ساعت بی‌فعالیت، از لیست حذف می‌شود
app.get('/api/owner/pending-signups', requireAuth, requireRole('owner'), (req, res) => {
  const now = Date.now();
  const list = Object.values(db.pendingSignups)
    .filter((p) => now - p.createdAt < PENDING_SIGNUP_TTL_MS)
    .map((p) => ({
      phone: p.phone,
      firstName: p.firstName,
      lastName: p.lastName,
      username: p.username,
      role: p.role,
      purpose: p.purpose || 'signup',
      createdAt: p.createdAt,
      telegram: db.users[p.phone]
        ? { firstName: db.users[p.phone].firstName || null, username: db.users[p.phone].username || null }
        : null,
      bale: db.baleUsers[p.phone]
        ? { firstName: db.baleUsers[p.phone].firstName || null, username: db.baleUsers[p.phone].username || null }
        : null,
      rubika: db.rubikaUsers[p.phone]
        ? { firstName: db.rubikaUsers[p.phone].firstName || null, username: db.rubikaUsers[p.phone].username || null }
        : null,
    }))
    .sort((a, b) => b.createdAt - a.createdAt);
  res.json({ ok: true, pending: list });
});

// دکمه‌ی «پاک کردن» تو پنل کلید رمزهای عبور — کل لیست منتظرهای کد را خالی می‌کند.
app.delete('/api/owner/pending-signups', requireAuth, requireRole('owner'), (req, res) => {
  db.pendingSignups = {};
  saveDB();
  res.json({ ok: true });
});

app.post('/api/owner/generate-code', requireAuth, requireRole('owner'), (req, res) => {
  const phone = normalizePhone(req.body.phone);
  if (!phone || !/^\+[1-9]\d{7,14}$/.test(phone)) {
    return res.status(400).json({ ok: false, message: 'شماره تلفن نامعتبر است.' });
  }
  // توجه: دیگر لازم نیست این شماره حتماً در ربات تلگرام لینک شده باشد —
  // این مسیر برای «دریافت کد از مالک» هم استفاده می‌شود، یعنی برای کسانی
  // که اصلاً تلگرام هم وصل نکرده‌اند و مالک شخصاً کد را به آن‌ها می‌دهد.
  const code = genCode();
  db.otps[phone] = { code, createdAt: Date.now(), expiresAt: Date.now() + OTP_TTL_MS, attempts: 0 };
  saveDB();
  res.json({ ok: true, code, phone });
});

/* --- کدهای یک‌بارمصرف مدیر ---
 * مالک یک کد می‌سازد؛ فقط همان یک بار برای ثبت‌نامِ «به‌عنوان مدیر»
 * قابل استفاده است و بعدش خودکار منقضی/غیرقابل‌استفاده می‌شود. */
app.post('/api/owner/admin-codes', requireAuth, requireRole('owner'), (req, res) => {
  let code = req.body && req.body.code ? String(req.body.code).trim() : '';
  if (!code) code = crypto.randomBytes(4).toString('hex').toUpperCase();
  if (db.adminCodes[code]) {
    return res.status(400).json({ ok: false, message: 'این کد از قبل وجود دارد.' });
  }
  db.adminCodes[code] = { createdAt: Date.now(), usedBy: null };
  saveDB();
  res.json({ ok: true, code });
});

app.get('/api/owner/admin-codes', requireAuth, requireRole('owner'), (req, res) => {
  const list = Object.entries(db.adminCodes)
    .map(([code, v]) => ({ code, createdAt: v.createdAt, usedBy: v.usedBy || null }))
    .sort((a, b) => b.createdAt - a.createdAt);
  res.json({ ok: true, codes: list });
});

app.post('/api/otp/send', async (req, res) => {
  const phone = normalizePhone(req.body.phone);
  if (!phone || !/^\+[1-9]\d{7,14}$/.test(phone)) {
    return res.status(400).json({ ok: false, message: 'شماره تلفن نامعتبر است.' });
  }

  const user = db.users[phone];
  if (!user) {
    return res.status(400).json({
      ok: false,
      message: 'این شماره هنوز در ربات تلگرام تایید نشده. ابتدا ربات را استارت کرده و شماره‌ی خود را ارسال کنید.',
    });
  }

  const existing = db.otps[phone];
  if (existing && Date.now() - existing.createdAt < RESEND_COOLDOWN_MS) {
    const wait = Math.ceil((RESEND_COOLDOWN_MS - (Date.now() - existing.createdAt)) / 1000);
    return res.status(429).json({ ok: false, message: `لطفاً ${wait} ثانیه صبر کنید و دوباره تلاش کنید.` });
  }

  const code = genCode();
  db.otps[phone] = { code, createdAt: Date.now(), expiresAt: Date.now() + OTP_TTL_MS, attempts: 0 };
  saveDB();

  try {
    await bot.sendMessage(
      user.chatId,
      `🔐 کد تایید شما: ${code}\nاین کد تا ۲ دقیقه دیگر معتبر است. آن را در اختیار کسی قرار ندهید.`
    );
    res.json({ ok: true });
  } catch (e) {
    console.error('sendMessage error:', e.message);
    res.status(500).json({ ok: false, message: 'ارسال پیام تلگرام ناموفق بود. دوباره تلاش کنید.' });
  }
});

// همون منطق /api/otp/send ولی برای ربات بله (پیام‌رسان جدا، لیست
// کاربران‌ِ لینک‌شده جدا: db.baleUsers به‌جای db.users).
app.post('/api/otp/send-bale', async (req, res) => {
  if (!BALE_BOT_TOKEN) {
    return res.status(400).json({ ok: false, message: 'ربات بله روی این سرور تنظیم نشده است.' });
  }
  const phone = normalizePhone(req.body.phone);
  if (!phone || !/^\+[1-9]\d{7,14}$/.test(phone)) {
    return res.status(400).json({ ok: false, message: 'شماره تلفن نامعتبر است.' });
  }

  const user = db.baleUsers[phone];
  if (!user) {
    return res.status(400).json({
      ok: false,
      message: 'این شماره هنوز در ربات بله تایید نشده. ابتدا ربات را استارت کرده و شماره‌ی خود را ارسال کنید.',
    });
  }

  const existing = db.otps[phone];
  if (existing && Date.now() - existing.createdAt < RESEND_COOLDOWN_MS) {
    const wait = Math.ceil((RESEND_COOLDOWN_MS - (Date.now() - existing.createdAt)) / 1000);
    return res.status(429).json({ ok: false, message: `لطفاً ${wait} ثانیه صبر کنید و دوباره تلاش کنید.` });
  }

  const code = genCode();
  db.otps[phone] = { code, createdAt: Date.now(), expiresAt: Date.now() + OTP_TTL_MS, attempts: 0 };
  saveDB();

  try {
    const result = await baleApiCall('sendMessage', {
      chat_id: user.chatId,
      text: `🔐 کد تایید شما: ${code}\nاین کد تا ۲ دقیقه دیگر معتبر است. آن را در اختیار کسی قرار ندهید.`,
    });
    if (!result || !result.ok) throw new Error((result && result.description) || 'unknown');
    res.json({ ok: true });
  } catch (e) {
    console.error('Bale sendMessage error:', e.message);
    res.status(500).json({ ok: false, message: 'ارسال پیام بله ناموفق بود. دوباره تلاش کنید.' });
  }
});

app.post('/api/otp/send-rubika', async (req, res) => {
  if (!RUBIKA_BOT_TOKEN) {
    return res.status(400).json({ ok: false, message: 'ربات روبیکا روی این سرور تنظیم نشده است.' });
  }
  const phone = normalizePhone(req.body.phone);
  if (!phone || !/^\+[1-9]\d{7,14}$/.test(phone)) {
    return res.status(400).json({ ok: false, message: 'شماره تلفن نامعتبر است.' });
  }

  const user = db.rubikaUsers[phone];
  if (!user) {
    return res.status(400).json({
      ok: false,
      message: 'این شماره هنوز در ربات روبیکا تایید نشده. ابتدا ربات را استارت کرده و شماره‌ی خود را ارسال کنید.',
    });
  }

  const existing = db.otps[phone];
  if (existing && Date.now() - existing.createdAt < RESEND_COOLDOWN_MS) {
    const wait = Math.ceil((RESEND_COOLDOWN_MS - (Date.now() - existing.createdAt)) / 1000);
    return res.status(429).json({ ok: false, message: `لطفاً ${wait} ثانیه صبر کنید و دوباره تلاش کنید.` });
  }

  const code = genCode();
  db.otps[phone] = { code, createdAt: Date.now(), expiresAt: Date.now() + OTP_TTL_MS, attempts: 0 };
  saveDB();

  try {
    await rubikaApiCall('sendMessage', {
      chat_id: user.chatId,
      text: `🔐 کد تایید شما: ${code}\nاین کد تا ۲ دقیقه دیگر معتبر است. آن را در اختیار کسی قرار ندهید.`,
    });
    res.json({ ok: true });
  } catch (e) {
    console.error('Rubika sendMessage error:', e.message);
    res.status(500).json({ ok: false, message: 'ارسال پیام روبیکا ناموفق بود. دوباره تلاش کنید.' });
  }
});

/* ---------------------------------------------------------------
 * فراموشی رمز عبور
 * رمز قبلی قابل نمایش نیست (فقط هش آن ذخیره شده). بعد از تایید کد یک
 * resetToken کوتاه‌مدت داده می‌شود: ورود به حساب یا ثبت رمز جدید.
 * شماره‌ی کامل هیچ‌وقت به کلاینت برنمی‌گردد (تا با یوزرنیم لو نرود).
 * --------------------------------------------------------------- */
const resetTokens = new Map(); // token -> { phone, expiresAt }
const RESET_TTL_MS = 10 * 60 * 1000;

function findResetAccount(identifier) {
  if (!identifier) return null;
  return db.accounts[normalizePhone(identifier)] || findAccountByUsername(identifier);
}
function maskPhone(p) {
  return p.slice(0, 5) + '*****' + p.slice(-3);
}
function getResetAccount(req, res) {
  const entry = resetTokens.get(String((req.body && req.body.resetToken) || ''));
  const account = entry && Date.now() < entry.expiresAt ? db.accounts[entry.phone] : null;
  if (!account) { res.status(400).json({ ok: false, message: 'مهلت بازیابی تمام شده است. دوباره تلاش کنید.' }); return null; }
  if (account.banned) { res.status(403).json({ ok: false, message: 'این حساب مسدود شده است.' }); return null; }
  return account;
}
function finishReset(req, res, account) {
  resetTokens.delete(req.body.resetToken);
  res.json({ ok: true, token: createSession(account.phone), account: publicAccount(account) });
}

app.post('/api/auth/reset/lookup', (req, res) => {
  const account = findResetAccount(req.body.identifier);
  if (!account) return res.status(404).json({ ok: false, message: 'حسابی با این شماره یا نام کاربری پیدا نشد.' });
  res.json({ ok: true, maskedPhone: maskPhone(account.phone) });
});

app.post('/api/auth/reset/send', async (req, res) => {
  const account = findResetAccount(req.body.identifier);
  if (!account) return res.status(404).json({ ok: false, message: 'حساب یافت نشد.' });
  const phone = account.phone;
  const method = req.body.method;

  if (method === 'owner') {
    // درخواست در پنل «کلید رمزهای عبور» مالک دیده می‌شود
    db.pendingSignups[phone] = {
      phone, firstName: account.firstName, lastName: account.lastName, username: account.username,
      role: account.role, purpose: 'reset', createdAt: Date.now(),
    };
    saveDB();
    return res.json({ ok: true });
  }

  const user = method === 'bale' ? db.baleUsers[phone] : method === 'rubika' ? db.rubikaUsers[phone] : null;
  const enabled = method === 'bale' ? BALE_BOT_TOKEN : RUBIKA_BOT_TOKEN;
  if (!enabled || !user) {
    return res.status(400).json({ ok: false, message: 'این روش برای شماره‌ی شما فعال نیست. ابتدا ربات را استارت کنید یا روش دیگری انتخاب کنید.' });
  }
  const existing = db.otps[phone];
  if (existing && Date.now() - existing.createdAt < RESEND_COOLDOWN_MS) {
    const wait = Math.ceil((RESEND_COOLDOWN_MS - (Date.now() - existing.createdAt)) / 1000);
    return res.status(429).json({ ok: false, message: `لطفاً ${wait} ثانیه صبر کنید و دوباره تلاش کنید.` });
  }
  const code = genCode();
  db.otps[phone] = { code, createdAt: Date.now(), expiresAt: Date.now() + OTP_TTL_MS, attempts: 0 };
  saveDB();
  try {
    const call = method === 'bale' ? baleApiCall : rubikaApiCall;
    const result = await call('sendMessage', {
      chat_id: user.chatId,
      text: `🔐 کد بازیابی رمز عبور: ${code}\nتا ۲ دقیقه معتبر است. آن را به کسی ندهید.`,
    });
    if (method === 'bale' && (!result || !result.ok)) throw new Error('bale send failed');
    res.json({ ok: true });
  } catch (e) {
    console.error('Reset send error:', e.message);
    res.status(500).json({ ok: false, message: 'ارسال کد ناموفق بود. دوباره تلاش کنید.' });
  }
});

app.post('/api/auth/reset/verify', (req, res) => {
  const account = findResetAccount(req.body.identifier);
  const rec = account && db.otps[account.phone];
  if (!rec) return res.status(400).json({ ok: false, message: 'ابتدا درخواست کد بدهید.' });
  if (Date.now() > rec.expiresAt || rec.attempts >= MAX_ATTEMPTS) {
    delete db.otps[account.phone];
    saveDB();
    return res.status(400).json({ ok: false, message: 'کد منقضی شده است. دوباره درخواست دهید.' });
  }
  if (String(req.body.code || '') !== rec.code) {
    rec.attempts += 1;
    saveDB();
    return res.status(400).json({ ok: false, message: 'کد وارد شده صحیح نیست.' });
  }
  delete db.otps[account.phone];
  delete db.pendingSignups[account.phone];
  saveDB();
  const resetToken = crypto.randomBytes(32).toString('hex');
  resetTokens.set(resetToken, { phone: account.phone, expiresAt: Date.now() + RESET_TTL_MS });
  res.json({ ok: true, resetToken, username: account.username });
});

app.post('/api/auth/reset/login', (req, res) => {
  const account = getResetAccount(req, res);
  if (account) finishReset(req, res, account);
});

app.post('/api/auth/reset/password', (req, res) => {
  const account = getResetAccount(req, res);
  if (!account) return;
  const password = String(req.body.password || '');
  if (!PASSWORD_RE.test(password) || !/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password)) {
    return res.status(400).json({ ok: false, message: 'رمز عبور باید ۸ تا ۱۶ کاراکتر باشد و شامل حرف کوچک، حرف بزرگ و عدد باشد.' });
  }
  const { salt, hash } = hashPassword(password);
  account.salt = salt;
  account.passwordHash = hash;
  // خروج از همه‌ی دستگاه‌های قبلی
  Object.keys(db.sessions).forEach((t) => {
    if (db.sessions[t].phone === account.phone) delete db.sessions[t];
  });
  finishReset(req, res, account);
});

app.post('/api/otp/verify', (req, res) => {
  const phone = normalizePhone(req.body.phone);
  const code = String(req.body.code || '').trim();
  const rec = db.otps[phone];

  if (!rec) {
    return res.status(400).json({ ok: false, message: 'ابتدا درخواست کد بدهید.' });
  }
  if (Date.now() > rec.expiresAt) {
    delete db.otps[phone];
    saveDB();
    return res.status(400).json({ ok: false, message: 'کد منقضی شده است. دوباره درخواست دهید.' });
  }
  if (rec.attempts >= MAX_ATTEMPTS) {
    delete db.otps[phone];
    saveDB();
    return res.status(400).json({ ok: false, message: 'تعداد تلاش‌های مجاز تمام شد. دوباره درخواست کد دهید.' });
  }
  if (code !== rec.code) {
    rec.attempts += 1;
    saveDB();
    return res.status(400).json({ ok: false, message: 'کد وارد شده صحیح نیست.' });
  }

  delete db.otps[phone];
  saveDB();
  const otpToken = crypto.randomBytes(32).toString('hex');
  signupTokens.set(otpToken, { phone, expiresAt: Date.now() + SIGNUP_TOKEN_TTL_MS });
  res.json({ ok: true, otpToken });
});

/* ---------------------------------------------------------------
 * حذف حساب (خود کاربر)
 * --------------------------------------------------------------- */
app.delete('/api/auth/account', requireAuth, (req, res) => {
  const phone = req.account.phone;
  delete db.accounts[phone];
  Object.keys(db.sessions).forEach((token) => {
    if (db.sessions[token].phone === phone) delete db.sessions[token];
  });
  saveDB();
  res.json({ ok: true });
});

/* ---------------------------------------------------------------
 * لیست عمومیِ مدیران — هر کاربر واردشده‌ای (حتی عضو عادی) می‌تواند این
 * را ببیند تا بداند چه کسانی مدیرند. فقط فیلدهای غیرحساس برگردانده
 * می‌شود (بدون شماره تلفن).
 * --------------------------------------------------------------- */
app.get('/api/accounts/admins', requireAuth, (req, res) => {
  const list = Object.values(db.accounts)
    .filter((a) => (a.role === 'admin' || a.role === 'owner') && !a.banned)
    .map((a) => ({ username: a.username, firstName: a.firstName, lastName: a.lastName, avatarUrl: a.avatarUrl || null, role: a.role }))
    .sort((a, b) => (a.role === 'owner' ? -1 : 1) - (b.role === 'owner' ? -1 : 1));
  res.json({ ok: true, admins: list });
});

/* ---------------------------------------------------------------
 * مدیریت کامل کاربران — فقط Owner
 * لیست همه، مسدود/رفع‌مسدودی، ترفیع به مدیر / تنزل به عضو.
 * حساب خودِ Owner هرگز قابل مسدودسازی یا تغییر نقش نیست.
 * --------------------------------------------------------------- */
app.get('/api/owner/accounts', requireAuth, requireRole('owner'), (req, res) => {
  const list = Object.values(db.accounts)
    .map((a) => publicAccount(a))
    .sort((a, b) => b.createdAt - a.createdAt);
  res.json({ ok: true, accounts: list });
});

app.post('/api/owner/accounts/:phone/ban', requireAuth, requireRole('owner'), (req, res) => {
  const phone = normalizePhone(req.params.phone);
  const target = db.accounts[phone];
  if (!target) return res.status(404).json({ ok: false, message: 'حساب یافت نشد.' });
  if (target.role === 'owner') return res.status(400).json({ ok: false, message: 'حساب مالک قابل مسدودسازی نیست.' });
  target.banned = !!(req.body && req.body.banned);
  if (target.banned) {
    // کاربر مسدودشده باید فوراً از حساب خارج شود؛ همه‌ی نشست‌هایش را باطل می‌کنیم.
    Object.keys(db.sessions).forEach((token) => {
      if (db.sessions[token].phone === phone) delete db.sessions[token];
    });
  }
  saveDB();
  res.json({ ok: true, account: publicAccount(target) });
});

app.post('/api/owner/accounts/:phone/role', requireAuth, requireRole('owner'), (req, res) => {
  const phone = normalizePhone(req.params.phone);
  const target = db.accounts[phone];
  if (!target) return res.status(404).json({ ok: false, message: 'حساب یافت نشد.' });
  if (target.role === 'owner') return res.status(400).json({ ok: false, message: 'نقش مالک قابل تغییر نیست.' });
  const role = req.body && req.body.role;
  if (role !== 'admin' && role !== 'member') return res.status(400).json({ ok: false, message: 'نقش نامعتبر است.' });
  target.role = role;
  saveDB();
  res.json({ ok: true, account: publicAccount(target) });
});

app.listen(PORT, () => {
  console.log(`✅ سرور روی http://localhost:${PORT} در حال اجراست`);
  console.log('✅ ربات تلگرام در حالت polling فعال است.');
});
