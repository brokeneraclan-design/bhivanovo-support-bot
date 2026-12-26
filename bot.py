"""Модератор чатов барахолок Zero / Limitless / Reflex / Vast.

Что делает:
  1. Проверяет тексты и подписи к медиа на спам/«ботов» по списку запрещённых
     паттернов, составному правилу (деньги + переход в ЛС) и повторам (флуд).
     При нарушении удаляет сообщение и ограничивает пользователя:
     запрет писать и отправлять медиасообщения.
  2. Ровно в 09:00, 14:00 и 19:00 по Москве (UTC+3, без перехода на летнее время)
     отправляет анонс во все настроенные чаты.

Запуск:
  1. Создайте бота у @BotFather и запишите токен в token.txt (или в BOT_TOKEN).
  2. Добавьте бота администратором в каждый чат с правами
     «Ограничивать участников» и «Удалять сообщения».
  3. pip install -r requirements.txt
  4. python bot.py
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import threading
from collections import defaultdict, deque
from datetime import datetime, time, timedelta, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from telegram import BotCommand, ChatPermissions, Update
from telegram.error import BadRequest, Forbidden, TelegramError
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, ContextTypes, MessageHandler, filters

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
TOKEN_FILE = BASE_DIR / "token.txt"
LOG_PATH = BASE_DIR / "bot.log"
ADS_PATH = BASE_DIR / "ads.json"

# Москва не использует летнее время, поэтому фиксированный UTC+3 всегда точен.
MSK = timezone(timedelta(hours=3), "MSK")

logger = logging.getLogger("bhivanovo_modbot")
cfg: dict = {}
compiled_patterns: list[re.Pattern[str]] = []
money_patterns: list[re.Pattern[str]] = []
contact_patterns: list[re.Pattern[str]] = []
link_regex = re.compile(r"(?:https?://|t\.me/)[A-Za-z0-9_./?=&%+#-]+", re.IGNORECASE)
history: dict[tuple[int, int], deque[tuple[float, str]]] = defaultdict(deque)
restrictions_count = 0
scheduler_task: asyncio.Task | None = None
chat_ids: set[int] = set()
chat_usernames: set[str] = set()
ad_drafts: dict[int, dict] = {}
ads_last_sent: dict[str, str] = {}  # key -> YYYY-MM-DD HH:MM


def load_config() -> None:
    global cfg, compiled_patterns, money_patterns, contact_patterns, chat_usernames
    with CONFIG_PATH.open(encoding="utf-8") as f:
        cfg = json.load(f)
    compiled_patterns = [re.compile(p, re.IGNORECASE) for p in cfg.get("forbidden_patterns", [])]
    money_patterns = [re.compile(p, re.IGNORECASE) for p in cfg.get("money_signals", [])]
    contact_patterns = [re.compile(p, re.IGNORECASE) for p in cfg.get("contact_signals", [])]
    chat_usernames = {
        str(c).lstrip("@").lower()
        for c in cfg["chats"]
        if str(c).startswith("@") or ("t.me/" in str(c))
    }
    chat_usernames.update(
        str(c).lower().split("t.me/")[-1]
        for c in cfg["chats"]
        if "t.me/" in str(c)
    )


def normalize(text: str) -> str:
    return text.replace("ё", "е").lower().strip()


def is_configured_chat(chat) -> bool:
    if chat.id in chat_ids:
        return True
    username = (getattr(chat, "username", None) or "").lower()
    return bool(username) and username in chat_usernames


def check_text(text: str) -> str | None:
    """Возвращает причину блокировки или None, если сообщение допустимо."""
    norm = normalize(text)
    if not norm:
        return None

    for rx in compiled_patterns:
        m = rx.search(norm)
        if m:
            return f"запрещённый текст: «{m.group(0)}»"

    if cfg.get("compound_rule_enabled", True):
        has_money = any(rx.search(norm) for rx in money_patterns)
        has_contact = any(rx.search(norm) for rx in contact_patterns)
        if has_money and has_contact:
            return "подозрительное предложение (деньги + переход в личные сообщения)"

    if cfg.get("block_links", True):
        allowed = [a.lower() for a in cfg.get("allowed_links", [])]
        for link in link_regex.findall(norm):
            clean = link.rstrip(".,!?;:)")
            if not any(a in clean for a in allowed):
                return f"ссылка на сторонний ресурс: {clean}"

    return None


def check_flood(chat_id: int, user_id: int, text: str) -> str | None:
    if not cfg.get("flood_enabled", True):
        return None
    window = float(cfg.get("flood_window_sec", 60))
    threshold = int(cfg.get("flood_threshold", 3))
    key = (chat_id, user_id)
    bucket = history[key]
    now = datetime.now(timezone.utc).timestamp()
    while bucket and now - bucket[0][0] > window:
        bucket.popleft()
    bucket.append((now, text))
    same = sum(1 for _, t in bucket if t == text)
    if same >= threshold:
        bucket.clear()
        return f"массовый повтор одного сообщения ({threshold}+ раз за {int(window)} сек.)"
    return None


async def is_admin(context: ContextTypes.DEFAULT_TYPE, chat_id: int, user_id: int) -> bool:
    try:
        member = await context.bot.get_chat_member(chat_id, user_id)
        return member.status in ("creator", "administrator")
    except TelegramError:
        return False


def restriction_permissions() -> ChatPermissions:
    # Явно отключаем и текст, и все виды медиа/сообщений (совместимо с PTB v21+).
    return ChatPermissions(
        can_send_messages=False,
        can_send_audios=False,
        can_send_documents=False,
        can_send_photos=False,
        can_send_videos=False,
        can_send_video_notes=False,
        can_send_voice_notes=False,
        can_send_polls=False,
        can_send_other_messages=False,
        can_add_web_page_previews=False,
    )

def format_user(user) -> str:
    name = escape(user.full_name or "—")
    username = f"@{escape(user.username)}" if user.username else "—"
    return f"{name} ({username}, ID <code>{user.id}</code>)"


async def send_violation_report(
    context: ContextTypes.DEFAULT_TYPE,
    *,
    chat,
    user,
    reason: str,
    message_text: str,
) -> None:
    if not cfg.get("report_enabled", True):
        return
    target = get_report_chat_id()
    if not target:
        return
    now = datetime.now(MSK).strftime("%Y-%m-%d %H:%M:%S %Z")
    chat_title = escape(chat.title or str(chat.id))
    chat_username = f" (@{escape(chat.username)})" if getattr(chat, "username", None) else ""
    text = (message_text or "").strip()
    if len(text) > 3500:
        text = text[:3500] + "…"
    report = (
        "🚨 <b>Отчёт о нарушении</b>\n\n"
        f"<b>Чат:</b> {chat_title}{chat_username} (<code>{chat.id}</code>)\n"
        f"<b>Время (МСК):</b> {escape(now)}\n"
        f"<b>Нарушитель:</b> {format_user(user)}\n"
        f"<b>Причина:</b> {escape(reason)}\n\n"
        f"<b>Сообщение нарушителя:</b>\n<pre>{escape(text) if text else '— (без текста/только медиа)'}</pre>"
    )
    try:
        await context.bot.send_message(chat_id=target, text=report, parse_mode="HTML")
    except TelegramError as e:
        logger.error(
            "Не удалось отправить отчёт в %s: %s. "
            "Убедитесь, что @Rezenski написал боту /start в личные сообщения.",
            target, e,
        )



def full_permissions() -> ChatPermissions:
    return ChatPermissions(
        can_send_messages=True,
        can_send_audios=True,
        can_send_documents=True,
        can_send_photos=True,
        can_send_videos=True,
        can_send_video_notes=True,
        can_send_voice_notes=True,
        can_send_polls=True,
        can_send_other_messages=True,
        can_add_web_page_previews=True,
    )


async def moderate(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    global restrictions_count
    msg = update.effective_message
    chat = update.effective_chat
    user = update.effective_user
    if not msg or not chat or not user or chat.type not in ("group", "supergroup"):
        return
    if not is_configured_chat(chat):
        return
    if user.id in cfg.get("ignored_user_ids", []):
        return

    text = msg.text or msg.caption or ""
    reason = check_text(text)
    if not reason:
        reason = check_flood(chat.id, user.id, normalize(text))
    if not reason:
        return

    try:
        member = await context.bot.get_chat_member(chat.id, user.id)
        if member.status in ("creator", "administrator"):
            return
    except TelegramError as e:
        logger.warning("Не удалось проверить статус пользователя %s: %s", user.id, e)
        return

    minutes = int(cfg.get("restrict_minutes", 0))
    until_date = None if minutes <= 0 else datetime.now(timezone.utc) + timedelta(minutes=minutes)

    try:
        await context.bot.restrict_chat_member(
            chat_id=chat.id,
            user_id=user.id,
            permissions=restriction_permissions(),
            until_date=until_date,
        )
    except (BadRequest, Forbidden, TelegramError) as e:
        logger.error("Не удалось ограничить %s в %s: %s", user.id, chat.id, e)
        return

    restrictions_count += 1

    if cfg.get("delete_offending_message", True):
        try:
            await msg.delete()
        except (BadRequest, Forbidden, TelegramError) as e:
            logger.warning("Не удалось удалить сообщение %s: %s", msg.message_id, e)

    logger.info(
        "Ограничен %s (@%s) в %s (%s): %s | текст: %s",
        user.full_name, user.username, chat.title or chat.id, reason, normalize(text)[:200]
    )

    await send_violation_report(
        context,
        chat=chat,
        user=user,
        reason=reason,
        message_text=text,
    )

    if cfg.get("post_restriction_notice", True):
        template = cfg.get("notice_text", "🚫 {user} ограничен(а): {reason}")
        notice = template.format(user=user.mention_html(), reason=escape(reason))
        try:
            await context.bot.send_message(
                chat_id=chat.id, text=notice, parse_mode="HTML"
            )
        except TelegramError as e:
            logger.warning("Не удалось отправить уведомление в %s: %s", chat.id, e)


def parse_schedule() -> list[time]:
    result = []
    for item in cfg.get("schedule_msk", ["09:00", "14:00", "19:00"]):
        hh, mm = (int(x) for x in str(item).split(":"))
        result.append(time(hour=hh, minute=mm, tzinfo=MSK))
    return sorted(result, key=lambda t: (t.hour, t.minute))


def next_slot(now: datetime) -> datetime:
    slots = parse_schedule()
    for slot in slots:
        candidate = datetime.combine(now.date(), slot, tzinfo=MSK)
        if candidate > now:
            return candidate
    first = slots[0]
    return datetime.combine(now.date() + timedelta(days=1), first, tzinfo=MSK)


async def send_scheduled(app: Application) -> None:
    text = cfg.get("scheduled_message", "")
    photo = cfg.get("scheduled_photo", "")
    if not text and not photo:
        logger.warning("Пустое сообщение для рассылки — проверьте config.json")
        return

    for target in cfg["chats"]:
        try:
            if photo:
                if os.path.isfile(photo):
                    with open(photo, "rb") as f:
                        await app.bot.send_photo(chat_id=target, photo=f, caption=text or None)
                else:
                    await app.bot.send_photo(chat_id=target, photo=photo, caption=text or None)
            elif cfg.get("split_scheduled_message", False):
                for part in text.split("\n\n"):
                    if part.strip():
                        await app.bot.send_message(chat_id=target, text=part.strip())
            else:
                await app.bot.send_message(chat_id=target, text=text)
            logger.info("Анонс отправлен в %s", target)
        except (BadRequest, Forbidden, TelegramError) as e:
            logger.error("Ошибка отправки в %s: %s", target, e)



def load_ads() -> list[dict]:
    if not ADS_PATH.exists():
        return []
    try:
        data = json.loads(ADS_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception as e:
        logger.error("Не удалось прочитать ads.json: %s", e)
        return []


def save_ads(ads: list[dict]) -> None:
    ADS_PATH.write_text(json.dumps(ads, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def is_admin_user(user_id: int) -> bool:
    allowed = set(cfg.get("admin_user_ids", []))
    report = cfg.get("report_chat_id")
    if isinstance(report, int):
        allowed.add(report)
    elif isinstance(report, str) and report.lstrip("-").isdigit():
        allowed.add(int(report))
    env = os.environ.get("REPORT_CHAT_ID", "").strip()
    if env.lstrip("-").isdigit():
        allowed.add(int(env))
    # Если список пуст — разрешаем (но лучше задать REPORT_CHAT_ID/admin_user_ids).
    return (not allowed) or (user_id in allowed)


def ad_time_keyboard(selected: set[str]):
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    rows = []
    row = []
    for h in range(24):
        t = f"{h:02d}:00"
        mark = "🟩" if t in selected else "⬜"
        row.append(InlineKeyboardButton(f"{mark}{h:02d}:00", callback_data=f"ad_t:{t}"))
        if len(row) == 4:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([InlineKeyboardButton("✅ Сохранить", callback_data="ad_save"),
                 InlineKeyboardButton("❌ Отмена", callback_data="ad_cancel")])
    return InlineKeyboardMarkup(rows)


async def cmd_ad(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat = update.effective_chat
    user = update.effective_user
    msg = update.effective_message
    if not chat or not user or not msg:
        return
    if chat.type != "private":
        await msg.reply_text("Команду /ad используйте в личке с ботом.")
        return
    if not is_admin_user(user.id):
        await msg.reply_text("Недостаточно прав.")
        return
    ad_drafts[user.id] = {"stage": "collecting", "messages": [], "times": set()}
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    await msg.reply_text(
        "Пришлите от 1 до 5 сообщений, которые нужно рассылать (текст/фото/видео и т.д.).\n"
        "Когда закончите — нажмите кнопку «Готово».",
        reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("✅ Готово", callback_data="ad_done"),
                                            InlineKeyboardButton("❌ Отмена", callback_data="ad_cancel")]]),
    )


async def cmd_adlist(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    user = update.effective_user
    if not msg or not user or not is_admin_user(user.id):
        return
    ads = load_ads()
    if not ads:
        await msg.reply_text("Рассылок нет.")
        return
    lines = []
    for i, ad in enumerate(ads, 1):
        times = ", ".join(ad.get("times", [])) or "—"
        cnt = len(ad.get("messages", []))
        status = "вкл" if ad.get("enabled", True) else "выкл"
        lines.append(f"{i}. [{status}] {cnt} сообщ., время: {times} (id={ad.get('id')})")
    lines.append("\nУдалить: /addel <id>")
    await msg.reply_text("\n".join(lines))


async def cmd_addel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    user = update.effective_user
    if not msg or not user or not is_admin_user(user.id):
        return
    if not context.args:
        await msg.reply_text("Использование: /addel <id>")
        return
    ad_id = context.args[0].strip()
    ads = load_ads()
    new_ads = [a for a in ads if str(a.get("id")) != ad_id]
    if len(new_ads) == len(ads):
        await msg.reply_text("Рассылка с таким id не найдена.")
        return
    save_ads(new_ads)
    await msg.reply_text(f"Рассылка {ad_id} удалена.")


async def handle_ad_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat = update.effective_chat
    user = update.effective_user
    msg = update.effective_message
    if not chat or not user or not msg or chat.type != "private":
        return
    draft = ad_drafts.get(user.id)
    if not draft or draft.get("stage") != "collecting":
        return
    if msg.text and msg.text.startswith("/"):
        return
    messages = draft["messages"]
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    if len(messages) >= 5:
        await msg.reply_text("Уже добавлено 5 сообщений. Нажмите «Готово».",
                             reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("✅ Готово", callback_data="ad_done"),
                                                                 InlineKeyboardButton("❌ Отмена", callback_data="ad_cancel")]]))
        return
    messages.append({"from_chat_id": chat.id, "message_id": msg.message_id})
    n = len(messages)
    await msg.reply_text(
        f"Получено {n}/5. Пришлите ещё сообщение или нажмите «Готово».",
        reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("✅ Готово", callback_data="ad_done"),
                                            InlineKeyboardButton("❌ Отмена", callback_data="ad_cancel")]]),
    )


async def handle_ad_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = update.effective_user
    if not query or not user:
        return
    data = query.data or ""
    if not data.startswith("ad_"):
        return
    await query.answer()
    draft = ad_drafts.get(user.id)
    if data == "ad_cancel":
        ad_drafts.pop(user.id, None)
        await query.edit_message_text("Рассылка отменена.")
        return
    if data == "ad_done":
        if not draft or not draft.get("messages"):
            await query.edit_message_text("Сначала пришлите хотя бы 1 сообщение. Используйте /ad заново.")
            ad_drafts.pop(user.id, None)
            return
        draft["stage"] = "choosing_times"
        draft.setdefault("times", set())
        await query.edit_message_text(
            "Выберите время рассылки (можно несколько). Нажмите на часы, затем «Сохранить».\n"
            "🟩 — выбрано, ⬜ — не выбрано.",
            reply_markup=ad_time_keyboard(draft["times"]),
        )
        return
    if data.startswith("ad_t:"):
        if not draft:
            await query.edit_message_text("Сессия истекла. Используйте /ad заново.")
            return
        t = data.split(":", 1)[1]
        times = draft.setdefault("times", set())
        if t in times:
            times.remove(t)
        else:
            times.add(t)
        await query.edit_message_reply_markup(reply_markup=ad_time_keyboard(times))
        return
    if data == "ad_save":
        if not draft or not draft.get("messages"):
            await query.edit_message_text("Нет сообщений. Используйте /ad заново.")
            ad_drafts.pop(user.id, None)
            return
        times = sorted(draft.get("times", set()))
        if not times:
            await query.answer("Выберите хотя бы одно время.", show_alert=True)
            return
        ads = load_ads()
        ad_id = str(int(datetime.now(MSK).timestamp()))
        ads.append({
            "id": ad_id,
            "messages": draft["messages"],
            "times": times,
            "enabled": True,
            "created_by": user.id,
        })
        save_ads(ads)
        ad_drafts.pop(user.id, None)
        await query.edit_message_text(
            f"✅ Рассылка сохранена (id={ad_id}).\n"
            f"Сообщений: {len(ads[-1]['messages'])}\n"
            f"Время (МСК, ежедневно): {', '.join(times)}\n\n"
            f"Список: /adlist\nУдалить: /addel {ad_id}"
        )
        return


async def send_ads_for_time(app: Application, now: datetime) -> None:
    hm = now.strftime("%H:%M")
    day_key = now.strftime("%Y-%m-%d")
    ads = load_ads()
    for ad in ads:
        if not ad.get("enabled", True):
            continue
        times = ad.get("times", [])
        if hm not in times:
            continue
        sent_key = f"{day_key}@{hm}"
        if ads_last_sent.get(str(ad.get('id'))) == sent_key:
            continue
        messages = ad.get("messages", [])
        if not messages:
            continue
        ok = 0
        for chat_id in chat_ids:
            for m in messages:
                try:
                    await app.bot.forward_message(
                        chat_id=chat_id,
                        from_chat_id=m["from_chat_id"],
                        message_id=m["message_id"],
                    )
                    ok += 1
                    await asyncio.sleep(0.3)
                except TelegramError as e:
                    logger.warning("Не удалось переслать ad %s в %s: %s", ad.get("id"), chat_id, e)
        ads_last_sent[str(ad.get('id'))] = sent_key
        logger.info("Рассылка ad %s отправлена (%s пересылок) на %s МСК", ad.get('id'), ok, hm)

async def scheduler_loop(app: Application) -> None:
    last_fired = None
    while True:
        now = datetime.now(MSK)
        hm = now.strftime("%H:%M")
        key = now.strftime("%Y-%m-%d %H:%M")
        if key != last_fired and now.second < 15:
            # основное расписание (09:00/14:00/19:00)
            if hm in set(cfg.get("schedule_msk", [])):
                logger.info("Срабатывание основного расписания: %s (МСК)", key)
                await send_scheduled(app)
            # рекламные/пользовательские рассылки
            try:
                await send_ads_for_time(app, now)
            except Exception as e:
                logger.error("Ошибка рассылки /ad: %s", e)
            last_fired = key
        await asyncio.sleep(20)


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    global runtime_report_chat_id
    chat = update.effective_chat
    user = update.effective_user
    if not chat or not user:
        return
    if chat.type == "private":
        target = report_target_username()
        if target and (user.username or "").lower() == target:
            runtime_report_chat_id = chat.id
            await update.message.reply_text(
                "Готово. Я буду присылать вам сюда отчёты о нарушениях "
                "(сообщение, время МСК, username/ID нарушителя).\n\n"
                f"Ваш chat_id: {chat.id} (можно сохранить в REPORT_CHAT_ID на Render, "
                "чтобы отчёты не терялись после перезапуска)."
            )
            logger.info("Отчёты будут отправляться в личный чат %s (@%s, id=%s)", user.full_name, user.username, chat.id)
            return
        await update.message.reply_text(
            "Этот бот модерирует чаты барахолок Иваново. "
            "Отчёты о нарушениях получает администратор."
        )
        return
    await update.message.reply_text("Бот работает. Используйте /status (для админов чата).")


async def cmd_chatid(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat = update.effective_chat
    await update.message.reply_text(
        f"Chat ID: <code>{chat.id}</code>\nUsername: @{chat.username or '—'}",
        parse_mode="HTML",
    )


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat = update.effective_chat
    if not await is_admin(context, chat.id, update.effective_user.id):
        return
    when = next_slot(datetime.now(MSK))
    await update.message.reply_text(
        f"Чатов в конфиге: {len(cfg['chats'])}\n"
        f"Запрещённых паттернов: {len(compiled_patterns)}\n"
        f"Ограничений за сессию: {restrictions_count}\n"
        f"Следующий анонс: {when.strftime('%Y-%m-%d %H:%M')} МСК",
    )


async def cmd_patterns(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat = update.effective_chat
    if not await is_admin(context, chat.id, update.effective_user.id):
        return
    lines = [f"{i + 1}. <code>{escape(p)}</code>" for i, p in enumerate(cfg["forbidden_patterns"])]
    await update.message.reply_text("Запрещённые паттерны:\n" + "\n".join(lines), parse_mode="HTML")


async def cmd_addpattern(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat = update.effective_chat
    if not await is_admin(context, chat.id, update.effective_user.id):
        return
    pattern = " ".join(context.args).strip()
    if not pattern:
        await update.message.reply_text("Использование: /addpattern <регулярное выражение или фраза>")
        return
    try:
        re.compile(pattern, re.IGNORECASE)
    except re.error as e:
        await update.message.reply_text(f"Некорректное регулярное выражение: {e}")
        return
    cfg["forbidden_patterns"].append(pattern)
    with CONFIG_PATH.open("w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    load_config()
    await update.message.reply_text(f"Добавлено: <code>{escape(pattern)}</code>", parse_mode="HTML")


async def cmd_unrestrict(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    chat = update.effective_chat
    if not await is_admin(context, chat.id, update.effective_user.id):
        return
    target_id = None
    if update.message.reply_to_message and update.message.reply_to_message.from_user:
        target_id = update.message.reply_to_message.from_user.id
    elif context.args and context.args[0].isdigit():
        target_id = int(context.args[0])
    if not target_id:
        await update.message.reply_text("Ответьте на сообщение пользователя или укажите его ID: /unrestrict <user_id>")
        return
    try:
        await context.bot.restrict_chat_member(
            chat_id=chat.id, user_id=target_id, permissions=full_permissions(), until_date=None
        )
        await update.message.reply_text(f"Пользователь {target_id} разблокирован.")
    except TelegramError as e:
        await update.message.reply_text(f"Не удалось разблокировать: {e}")


async def on_startup(app: Application) -> None:
    global scheduler_task
    load_config()
    for target in cfg["chats"]:
        try:
            info = await app.bot.get_chat(target)
            chat_ids.add(info.id)
            logger.info("Чат подключён: %s (%s)", info.title, info.id)
        except TelegramError as e:
            logger.warning("Не удалось получить %s: %s (будет проверять по username)", target, e)

    await app.bot.set_my_commands([
        BotCommand("start", "Запуск / регистрация для отчётов"),
        BotCommand("status", "Статус бота"),
        BotCommand("ad", "Создать рассылку (админ)"),
        BotCommand("adlist", "Список рассылок"),
        BotCommand("addel", "Удалить рассылку"),
        BotCommand("patterns", "Список запрещённых паттернов"),
        BotCommand("addpattern", "Добавить паттерн (админам)"),
        BotCommand("unrestrict", "Разблокировать пользователя (админам)"),
        BotCommand("chatid", "Показать ID чата"),
    ])
    scheduler_task = asyncio.create_task(scheduler_loop(app))


async def on_shutdown(app: Application) -> None:
    if scheduler_task:
        scheduler_task.cancel()
        try:
            await scheduler_task
        except asyncio.CancelledError:
            pass


runtime_report_chat_id: int | None = None


def report_target_username() -> str:
    return str(cfg.get("report_to", "")).lstrip("@").strip().lower()


def get_token() -> str:
    token = os.environ.get("BOT_TOKEN", "").strip()
    if not token and TOKEN_FILE.exists():
        token = TOKEN_FILE.read_text(encoding="utf-8").strip()
    if not token:
        raise SystemExit(
            "Не найден токен бота. Создайте файл token.txt рядом с bot.py "
            "или задайте переменную окружения BOT_TOKEN."
        )
    return token


def get_report_chat_id() -> str | int | None:
    global runtime_report_chat_id
    env = os.environ.get("REPORT_CHAT_ID", "").strip()
    if env:
        return int(env) if env.lstrip("-").isdigit() else env
    cfg_val = cfg.get("report_chat_id")
    if cfg_val not in (None, "", 0):
        return cfg_val
    if runtime_report_chat_id:
        return runtime_report_chat_id
    target = cfg.get("report_to")
    return target or None


def start_health_server() -> None:
    """Мини-HTTP сервер /health, чтобы облачный хостинг видел, что процесс жив."""
    port = int(os.environ.get("PORT", "8000"))

    class HealthHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"OK")

        def log_message(self, format, *args):
            pass

    try:
        server = HTTPServer(("0.0.0.0", port), HealthHandler)
    except OSError as e:
        logger.warning("Не удалось поднять /health на порту %s: %s", port, e)
        return
    threading.Thread(target=server.serve_forever, daemon=True).start()
    logger.info("Health-сервер слушает порт %s (/health)", port)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(LOG_PATH, encoding="utf-8"),
        ],
    )
    # Не логировать URL с токеном бота
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("telegram.ext").setLevel(logging.INFO)
    load_config()
    start_health_server()
    app = Application.builder().token(get_token()).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("chatid", cmd_chatid))
    app.add_handler(CommandHandler("status", cmd_status))
    app.add_handler(CommandHandler("patterns", cmd_patterns))
    app.add_handler(CommandHandler("addpattern", cmd_addpattern))
    app.add_handler(CommandHandler("unrestrict", cmd_unrestrict))
    app.add_handler(CommandHandler("ad", cmd_ad))
    app.add_handler(CommandHandler("adlist", cmd_adlist))
    app.add_handler(CommandHandler("addel", cmd_addel))
    app.add_handler(CallbackQueryHandler(handle_ad_callback, pattern=r"^ad_"))
    app.add_handler(MessageHandler(filters.ChatType.PRIVATE & (~filters.COMMAND), handle_ad_message))
    app.add_handler(MessageHandler(filters.ALL, moderate))
    app.post_init = on_startup
    app.post_shutdown = on_shutdown
    logger.info("Бот запущен. Чаты: %s", ", ".join(cfg["chats"]))
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
