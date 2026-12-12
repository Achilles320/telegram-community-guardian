import os, time, secrets, logging, re, hmac, hashlib
from flask import Flask, request, abort
import requests
app = Flask(__name__)
TOKEN=os.environ['BOT_TOKEN']; SECRET=os.environ['WEBHOOK_SECRET']; CHAT_REF=os.environ['CHAT_ID']; CHAT=None
BASE='https://api.telegram.org/bot'+TOKEN+'/'
logging.basicConfig(level=logging.INFO)
PERMS=['can_send_messages','can_send_audios','can_send_documents','can_send_photos','can_send_videos','can_send_video_notes','can_send_voice_notes','can_send_polls','can_send_other_messages','can_add_web_page_previews']
def api(method, **kw):
    try:
        r=requests.post(BASE+method,json=kw,timeout=8).json()
    except Exception:
        raise RuntimeError('Telegram request failed') from None
    if not r.get('ok'): raise RuntimeError(method+' failed: '+str(r.get('error_code')))
    return r['result']
CHAT=api('getChat',chat_id=CHAT_REF)['id']
def sign(s): return hmac.new(SECRET.encode(),s.encode(),hashlib.sha256).hexdigest()[:16]
def challenge(uid):
    a,b=secrets.randbelow(15)+2,secrets.randbelow(15)+2
    answer=a+b; choices={answer}
    while len(choices)<4: choices.add(answer+secrets.randbelow(13)-6)
    options=list(choices); secrets.SystemRandom().shuffle(options)
    deadline=int(time.time())+300
    buttons=[]
    for n in options:
        payload=f'{uid}:{deadline}:{n}'
        proof=sign(payload) if n==answer else secrets.token_hex(8)
        buttons.append({'text':str(n),'callback_data':f'v:{payload}:{proof}'})
    return f'Welcome! 欢迎入群！\nPlease verify within 5 minutes / 请在5分钟内验证：\n{a} + {b} = ?', {'inline_keyboard':[buttons[:2],buttons[2:]]}
def join(user):
    if user.get('is_bot'): return
    uid=user['id']; member=api('getChatMember',chat_id=CHAT,user_id=uid)
    if member['status']!='member': return
    api('restrictChatMember',chat_id=CHAT,user_id=uid,permissions={k:False for k in PERMS},use_independent_chat_permissions=True,until_date=int(time.time())+600)
    msg,kb=challenge(uid)
    api('sendMessage',chat_id=CHAT,text=f"User {uid}\n"+msg,reply_markup=kb)
@app.get('/')
def health(): return 'OK'
@app.post('/telegram')
def webhook():
    if not hmac.compare_digest(request.headers.get('X-Telegram-Bot-Api-Secret-Token',''),SECRET): abort(403)
    u=request.get_json(); c=u.get('chat_member'); q=u.get('callback_query'); m=u.get('message')
    try:
        if c and c['chat']['id']==CHAT:
            old,new=c['old_chat_member'],c['new_chat_member']
            if old['status'] in ('left','kicked') and new['status']=='member': join(new['user'])
        elif q and q.get('message',{}).get('chat',{}).get('id')==CHAT and q.get('data','').startswith('v:'):
            _,uid,deadline,n,proof=q['data'].split(':'); uid=int(uid)
            if q['from']['id']!=uid: answer='This is not your verification.'
            elif time.time()>int(deadline): answer='Expired. Please contact an admin.'
            elif not hmac.compare_digest(sign(f'{uid}:{deadline}:{n}'),proof): answer='Incorrect. Try again.'
            else:
                member=api('getChatMember',chat_id=CHAT,user_id=uid)
                if member['status']=='restricted' and member.get('is_member'):
                    if abs(member.get('until_date',0)-(int(deadline)+300))>10: answer='Contact an admin.'
                    else:
                        api('restrictChatMember',chat_id=CHAT,user_id=uid,permissions={k:True for k in PERMS},use_independent_chat_permissions=True)
                        answer='Verified! 验证成功。'
                        api('editMessageText',chat_id=CHAT,message_id=q['message']['message_id'],text=f'✅ User {uid} verified.')
                else: answer='No active verification.'
            api('answerCallbackQuery',callback_query_id=q['id'],text=answer)
        elif m and m['chat']['id']==CHAT and m.get('from') and not m.get('sender_chat'):
            body=m.get('text',m.get('caption',''))
            if re.search(r'(?i)(send|share|enter|submit)\s+(?:your\s+)?(?:seed phrase|private key|recovery phrase)',body):
                member=api('getChatMember',chat_id=CHAT,user_id=m['from']['id'])
                if member['status'] not in ('administrator','creator'):
                    api('deleteMessage',chat_id=CHAT,message_id=m['message_id'])
    except Exception as e:
        app.logger.warning('Update failed: %s',type(e).__name__)
        return 'retry',503
    return 'OK'
if __name__=='__main__':
    if os.environ.get('PUBLIC_URL') or os.environ.get('RENDER_EXTERNAL_URL'):
        api('setWebhook',url=(os.environ.get('PUBLIC_URL') or os.environ['RENDER_EXTERNAL_URL']).rstrip('/')+'/telegram',secret_token=SECRET,allowed_updates=['chat_member','message','callback_query'])
    app.run(host='0.0.0.0',port=int(os.environ.get('PORT',10000)))
