"""
Multilingual Text Classification & Social Engineering Analysis Engine.
Analyzes ALL text line-by-line and as a whole message.
Supports English, Thai (ไทย), Spanish, French, German, Chinese and Japanese.

This is a rule-based (regular-expression) classifier, not a trained language model. Each scam
archetype has a list of cue patterns; the more *distinct* cues of one archetype a message contains,
the higher that archetype scores. Each archetype is counted once per message.
"""

import re
from typing import Dict, Any, List, Optional, Tuple

from backend.services.sender_checks import check_sender, find_disguised_word, plain_letters
from backend.services.storage_lures import NAMELESS_COPYRIGHT, VAGUE_ORDER, storage_cues, storage_lure_weight

# ==============================================================================
# Multilingual Threat Matrices & Pattern Schedules
# ==============================================================================

# 1. Urgency & Coercion Triggers (Deadlines, Penalties, Pressure)
URGENCY_PATTERNS = [
    # English
    r"(?i)\bwithin\s+(?:\d+\s*(?:hours?|hrs?|mins?|minutes?|seconds?)|(?:\d|1[0-4])\s*(?:business\s+|working\s+)?days?)\b",  # 30 days is a normal term
    r"(?i)\b(?:immediately|urgent(?:ly)?|immediate\s+action|action\s+required|act\s+now)\b",
    r"(?i)\b(?:account\s+(?:will\s+be\s+|has\s+been\s+)?(?:suspended|restricted|locked|closed|blocked|terminated|disabled))\b",
    r"(?i)\b(?:final\s+warning|last\s+notice|time\s+sensitive|critical\s+alert|final\s+notice)\b",
    r"(?i)\b(?:verify\s+(?:now|immediately)|update\s+(?:immediately|now)|confirm\s+(?:within|now))\b",
    r"(?i)\b(?:service\s+(?:interruption|disconnection|cancellation|termination))\b",
    r"(?i)\b(?:pending\s+suspension|access\s+restricted|temporary\s+lock)\b",
    r"(?i)\b(?:to\s+prevent\s+(?:suspension|closure|deletion|loss\s+of\s+access))\b",
    r"(?i)\b(?:respond\s+within|expires\s+in|valid\s+for\s+\d+\s*(?:hours?|hrs?))\b",
    r"(?i)\b(?:has\s+been|is|was|will\s+be)\s+(?:temporarily\s+|permanently\s+)?(?:locked|suspended|restricted|disabled|limited|frozen|deactivated)\b",
    # Thai ("ทางด่วน" = expressway, so it is excluded)
    r"(?:ระงับ|ถูกระงับ|อายัด|ล็อค|ปิดกั้น|ยกเลิก)บัญชี|บัญชี(?:ของ(?:ท่าน|คุณ))?(?:ถูก|จะถูก)(?:ระงับ|อายัด|ล็อค|ปิด)",
    r"(?:ด่วนที่สุด|(?<!ทาง)ด่วน|ทันที|ดำเนินการทันที|โปรดดำเนินการ|รีบดำเนินการ)",
    r"ภายใน\s*(?:\d+\s*(?:ชั่วโมง|ชม|นาที)|(?<!\d)(?:\d|1[0-4])\s*วัน)",
    r"(?:ใกล้หมดอายุ|ก่อนถูกตัดสิทธิ์|หมดเขตภายใน|สิ้นสุดวันนี้)",
    r"(?:แจ้งเตือนความปลอดภัย|แจ้งเตือนด่วน|ความปลอดภัยขั้นวิกฤต)",
    # Spanish / French / German
    r"(?i)\b(?:cuenta\s+(?:ha\s+sido\s+)?(?:suspendida|bloqueada|cerrada)|urgente|de\s+inmediato|plazo\s+de\s+\d+\s+horas)\b",
    r"(?i)\b(?:compte\s+(?:a\s+été\s+)?(?:suspendu|bloqué)|urgent|immédiatement|action\s+requise)\b",
    r"(?i)\b(?:konto\s+(?:wurde\s+)?(?:gesperrt|eingeschränkt)|dringend|sofort|letzte\s+mahnung)\b",
    # Chinese / Japanese
    r"(?:账户被冻结|账号异常|紧急通知|立即处理|逾期将被注销)",
    r"(?:アカウント停止|利用制限|緊急|直ちにご対応|期限内に)"
]

# 2. Account Security & Credential Theft Prompts
CREDENTIAL_PATTERNS = [
    # English
    r"(?i)\b(?:enter\s+(?:your\s+)?(?:password|pin|passcode|security\s+code|credentials))\b",
    r"(?i)\b(?:(?:verify|validate)\s+(?:your\s+)?(?:account|identity|password|credentials|ownership|profile|seed\s+phrase|wallet))\b",
    r"(?i)\b(?:confirm\s+(?:your\s+)?(?:billing|password|credit\s+card|cvv|bank\s+details|ssn|social\s+security|credentials|identity|account|details|information))\b",
    r"(?i)\b(?:log\s*in\s+to\s+(?:verify|restore|unlock|reactivate|confirm|resolve))\b",
    r"(?i)\b(?:security\s+(?:check|verification|update|challenge|prompt))\b",
    r"(?i)\b(?:reset\s+(?:your\s+)?password|update\s+(?:your\s+)?login)\b",
    r"(?i)\b(?:unrecognized\s+sign-in|suspicious\s+login|new\s+device\s+login)\b",
    r"(?i)\b(?:click\s+(?:here\s+)?to\s+(?:login|verify|sign\s+in|authenticate))\b",
    r"(?i)\b(?:unusual|suspicious|unauthori[sz]ed)\s+(?:sign[- ]?in|log[- ]?in|activity|access)\b",
    r"(?i)\b(?:update\s+(?:your\s+)?(?:billing|payment)(?:\s+(?:info(?:rmation)?|details|method))?)\b",
    r"(?i)\b(?:seed\s+phrase|recovery\s+phrase|private\s+key|secret\s+phrase)\b",
    # Thai (a verb is required: merely mentioning "รหัสผ่าน" is not a request for it)
    r"ยืนยัน(?:ตัวตน|ข้อมูล|บัญชี|สิทธิ์|ความเป็นเจ้าของ)",
    r"(?:อัปเดต|ปรับปรุง|แก้ไข|กรอก)ข้อมูล(?:ส่วนตัว|บัญชี|ความปลอดภัย)?",
    r"(?:กรอก|ป้อน|ใส่|แจ้ง|ส่ง|บอก|ระบุ)\s*รหัส(?:ผ่าน|\s*pin|\s*otp|รักษาความปลอดภัย)?|ขอ\s*otp",
    r"เข้าสู่ระบบเพื่อ(?:ยืนยัน|แก้ไข|ปลดล็อค|กู้คืน)",
    r"เลข(?:บัตรประชาชน|บัตรเครดิต)|รหัส\s*cvv",
    r"ตรวจพบ(?:การเข้าสู่ระบบ|บุคคลอื่น|อุปกรณ์อื่น|ความผิดปกติ)",
    # Multilingual
    r"(?i)\b(?:introduzca\s+su\s+contraseña|verificar\s+(?:su\s+)?(?:cuenta|identidad)|actualizar\s+datos)\b",
    r"(?i)\b(?:entrez\s+votre\s+mot\s+de\s+passe|vérifier\s+votre\s+(?:identité|compte))\b",
    r"(?i)\b(?:passwort\s+eingeben|konto\s+bestätigen|verdächtige\s+anmeldung)\b",
    r"(?:请输入密码|验证您的身份|账号安全认证|异常登录)",
    r"(?:パスワードを入力|本人確認|アカウント確認|不正アクセス)"
]

# 3. Fake Invoices & Auto-Renewals (a bare price is NOT a cue by itself)
INVOICE_FINANCIAL_PATTERNS = [
    # English
    r"(?i)\b(?:invoice\s*#?|order\s+receipt|billing\s+statement|order\s+confirmation)\b",
    r"(?i)\b(?:auto[- ]?renew(?:al|ed)?|annual\s+subscription|subscription\s+(?:has\s+been\s+|was\s+)?renewed)\b",
    r"(?i)\b(?:amount\s+(?:was\s+)?charged|charged\s+to\s+your\s+account|debited\s+from|successfully\s+deducted)\b",
    r"(?i)\b(?:geek\s+squad|norton|mcafee|lifelock|best\s+buy|paypal\s+invoice)\b",
    r"(?i)\b(?:if\s+you\s+did\s+not\s+(?:authorize|make|recognize|order)|didn't\s+make\s+this\s+purchase)\b",
    r"(?i)\b(?:suspicious|unauthori[sz]ed|unrecogni[sz]ed)\s+(?:order|charge|payment|purchase|transaction)\b",
    r"(?i)\b(?:to\s+(?:cancel|dispute|refund|claim\s+a\s+refund|stop\s+this\s+charge))\b",
    # Thai
    r"ใบแจ้งหนี้|ยอดชำระ|ตัดเงินอัตโนมัติ|หักเงินสำเร็จ|ค่าบริการรายปี|ต่ออายุ(?:สมาชิก)?",
    r"หากไม่ได้ทำรายการ|ยกเลิกรายการ|ขอเงินคืน|ติดต่อยกเลิก",
    r"โอนเงินค่ามัดจำ|ค่าค้ำประกัน|ปลดล็อคยอดเงิน|ค่าปลดล็อค",
    # Multilingual
    r"(?i)\b(?:factura\s*#?|renovación\s+automática|cargo\s+a\s+su\s+cuenta|cancelar\s+suscripción)\b",
    r"(?i)\b(?:facture\s*#?|renouvellement\s+automatique|montant\s+débité)\b",
    r"(?i)\b(?:rechnung\s*#?|automatische\s+verlängerung|abbuchung)\b",
    r"(?:发票|自动续费|扣款成功|退款申请)",
    r"(?:請求書|自動更新|引き落とし|利用明細)"
]

# 4. Parcel *problem* cues (ordinary tracking notices and courier names are not cues)
DELIVERY_PATTERNS = [
    # English
    r"(?i)\b(?:package|parcel|shipment|item)\b.{0,80}?\b(?:cannot\s+be\s+delivered|could\s+not\s+be\s+delivered|on\s+hold|delayed|detained|stopped|undelivered|returned\s+to\s+sender)\b",
    r"(?i)\b(?:package|parcel|shipment)\s+(?:is\s+)?(?:pending|on\s+hold|delayed|detained|stopped|held)\b",
    r"(?i)\b(?:customs\s+(?:fee|duty|clearance|tax|charge))\b",
    r"(?i)\b(?:reschedule\s+(?:your\s+)?delivery|update\s+(?:your\s+)?(?:delivery\s+)?address|incomplete\s+(?:street\s+)?address|missing\s+address|invalid\s+address)\b",
    r"(?i)\b(?:pay\s+(?:a\s+)?(?:redelivery|customs|postage)\s+fee|(?:re)?delivery\s+fee)\b",
    r"(?i)\bpay\s+(?:the\s+|a\s+)?[\$£€฿]?\s?\d{1,4}(?:[.,]\d{1,2})?\s*(?:usd|thb|baht|eur|gbp)?\s*(?:for\s+)?(?:shipping|postage|delivery|redelivery|customs)\b",
    r"(?i)\byou\s+have\s+\(?\d\)?\s+(?:package|parcel)s?\s+(?:waiting|pending)\b",
    # Thai
    r"พัสดุ(?:ของคุณ|ของท่าน)?(?:ตกค้าง|ส่งไม่สำเร็จ|ไม่สามารถจัดส่ง|ถูกระงับ|รอนำส่ง|เสียหาย|สูญหาย|ถูกตีกลับ)",
    r"ที่อยู่ไม่ถูกต้อง|อัปเดตที่อยู่|แก้ไขที่อยู่(?:จัดส่ง)?|ข้อมูลที่อยู่ไม่สมบูรณ์",
    r"ชำระค่า(?:ธรรมเนียม|ส่งพัสดุ|บริการจัดส่ง|ภาษีศุลกากร)",
    # Multilingual
    r"(?i)\b(?:paquete\s+(?:pendiente|no\s+se\s+pudo\s+entregar)|actualizar\s+dirección|pagar\s+tasa\s+de\s+envío)\b",
    r"(?i)\b(?:colis\s+(?:en\s+attente|suspendu)|mettre\s+à\s+jour\s+l'adresse|frais\s+de\s+livraison)\b",
    r"(?i)\b(?:paket\s+konnte\s+nicht\s+zugestellt\s+werden|adresse\s+aktualisieren|zollgebühr)\b",
    r"(?:包裹未送达|包裹投递失败|地址不详|支付关税|运费待付)",
    r"(?:お荷物のお届け|再配達|不在通知|お届け先住所の確認)"
]

# 5. Call to Action (CTA) & Link Prompts
CTA_PATTERNS = [
    # English
    r"(?i)\b(?:click\s+(?:here|the\s+link|below)|tap\s+(?:here|the\s+link)|follow\s+(?:this\s+)?link)\b",
    r"(?i)\b(?:visit\s+(?:link|our\s+website|portal)|go\s+to\s+link|track\s+here)\b",
    r"(?i)\b(?:scan\s+(?:the\s+)?qr(?:\s+code)?)\b",
    r"(?i)\badd\s+(?:our\s+|my\s+|us\s+on\s+|me\s+on\s+)?(?:line|whatsapp|telegram|wechat)\b",
    r"(?i)\b(?:unlock|verify|update|review|confirm|pay|log\s*in|sign\s*in|claim|appeal)\s+(?:it\s+)?(?:here|now|at|below|today)\b",
    # Thai
    r"(?i)\breview\s+billing\b|\b(?:renew|upgrade|restore)\s+(?:now|storage|access|my\s+plan)\b|\bkeep\s+my\s+(?:photos|files|storage)\b",
    r"คลิก(?:ลิงก์|ลิ้งค์|ที่นี่)?|กด(?:ลิงก์|ลิ้งค์|ที่นี่)|แตะที่นี่",
    r"ยืนยันที่นี่|ดำเนินการที่ลิงก์",
    r"แอดไลน์|@line|เพิ่มเพื่อน|ติดต่อทางไลน์|ทักไลน์|lin\.ee",
    r"สแกน\s*(?:qr|คิวอาร์)",
    # Multilingual
    r"(?i)\b(?:haga\s+clic\s+aquí|pulse\s+el\s+enlace|cliquez\s+ici|klicken\s+sie\s+hier)\b",
    r"(?:点击链接|立即点击|扫描二维码|こちらをクリック|リンクを開く)"
]

# 6. Customer Support Vishing / Phone Number Traps
VISHING_PHONE_PATTERNS = [
    r"(?i)\b(?:call\s+(?:us\s+|support\s+|our\s+team\s+|immediately\s+at|toll[- ]?free)?[:\s]*)(\+?1?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})\b",
    r"(?i)\b(?:toll[- ]?free|helpline|customer\s+support\s+number|helpdesk|contact\s+support\s+at)\b",
    r"(?i)\b(?:dial|ring|call)\s+(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
    r"โทรกลับทันที|ติดต่อฝ่ายบริการ(?:ลูกค้า)?|ติดต่อเจ้าหน้าที่|สายด่วน(?:ร้องเรียน)?|โทรสอบถาม",
    r"(?i)\b(?:llame\s+(?:a\s+soporte|al\s+número)|línea\s+gratuita)\b",
    r"(?:添加客服微信|添加客服QQ|联系客服专线|拨打热线|サポートにお電話)"
]

# 7. Prize, Lottery, Gift Card & Survey Lures
PRIZE_PATTERNS = [
    # English
    r"(?i)\b(?:congratulations|congrats|lucky\s+(?:winner|customer|visitor))\b",
    r"(?i)\b(?:you\s+have\s+(?:been\s+selected|won)|you(?:'ve|\s+have)?\s+won|chosen\s+to\s+receive|winner\s+selected)\b",
    r"(?i)\b(?:claim\s+(?:your\s+)?(?:prize|reward|gift\s+card|voucher|bonus|payout))\b",
    r"(?i)\b(?:free\s+(?:iphone|ipad|macbook|samsung|crypto|walmart\s+card|amazon\s+gift))\b",
    r"(?i)\b(?:survey\s+reward|complete\s+survey\s+to\s+win|promotional\s+giveaway)\b",
    # Thai
    r"ยินดีด้วย|คุณได้รับสิทธิ์|ผู้โชคดี|รับสิทธิ์พิเศษ",
    r"คะแนน(?:สะสม)?(?:ของคุณ|ของท่าน)?ใกล้หมดอายุ|แลก(?:ของ)?รางวัล|รับของขวัญฟรี",
    r"รับเงินช่วยเหลือ|เงินเยียวยา|แจกฟรี|รับทองฟรี|เงินชดเชย|ค่าชดเชย",
    # Multilingual
    r"(?i)\b(?:felicidades|has\s+ganado|reclamar\s+premio|félicitations|vous\s+avez\s+gagné)\b",
    r"(?:恭喜中奖|获得免费礼品|幸运用户|积分即将到期兑换)",
    r"(?:当選おめでとうございます|賞品を受け取る|ポイントの有効期限)"
]

# 8. Government, Law Enforcement & Police Threats
GOV_POLICE_PATTERNS = [
    r"หมายศาล|หมายเรียก|หมายจับ|ตำรวจแห่งชาติ|สถานีตำรวจ|กรมสอบสวนคดีพิเศษ|(?<![a-z])dsi(?![a-z])|ปปง|ฟอกเงิน|คดีฟอกเงิน|บัญชีม้า",
    r"มีความผิดทางอาญา|ยึดทรัพย์|อายัดเงิน|ดำเนินคดีตามกฎหมาย|ถูกดำเนินคดี",
    r"(?i)\b(?:court\s+summons|arrest\s+warrant|warrant\s+for\s+your\s+arrest|fbi\s+warning|law\s+enforcement|money\s+laundering(?:\s+investigation)?)\b",
    r"(?i)\b(?:orden\s+judicial|policía\s+nacional|delito\s+fiscal|embargo)\b",
    r"(?:公安局传唤|法院传票|涉及洗钱|冻结涉案资金|警察署|裁判所|法的措置)"
]

# 9. Job, Crypto, Investment & Work-From-Home Scams
JOB_CRYPTO_PATTERNS = [
    r"(?i)\b(?:work\s+from\s+home|earn\s+\$\d{2,4}\s*(?:per|\/)\s*(?:day|week|month))\b",
    r"(?i)\b(?:daily\s+salary|part[- ]?time\s+job|online\s+typing\s+job|data\s+entry\s+job)\b",
    r"(?i)\b(?:whatsapp\s+group|telegram\s+(?:channel|bot|manager|contact|group))\b",
    r"(?i)\b(?:(?:guaranteed|risk[- ]free)\s+(?:returns?|profits?|income)|crypto\s+mining\s+profit)\b",
    r"(?i)\b(?:double\s+your\s+(?:money|investment|crypto|deposit))\b",
    r"(?i)\b\d{1,3}\s?%\s+(?:daily|weekly|monthly|per\s+(?:day|week|month)|returns?|profit)",
    r"(?i)\b(?:insider|vip)\s+(?:trading\s+)?(?:tips?|signals?|group)\b|\bcrypto\s+signals?\b",
    r"(?i)\b(?:deposit|transfer|invest|send)\s+(?:\$?\d[\d,.]*\s*)?(?:usdt|btc|bitcoin|eth|crypto)\b",
    r"(?i)\bearn\s+(?:up\s+to\s+)?[\$฿£€]?\d[\d,]*(?:\s*[-–~]\s*[\$฿£€]?\d[\d,]*)?\s*(?:thb|baht|usd|dollars|บาท)?\s*(?:per|a|/|every)\s*(?:day|week|hour)\b",
    r"(?i)\b(?:rating|rate|review|like|liking|reviewing)\s+(?:products|videos|hotels|apps|posts)\b",
    r"(?i)\bsend\s+\$?\d[\d,.]{0,10}\s*(?:usdt|btc|bitcoin|eth|crypto)\b[^\n]{0,40}\b(?:get|receive|earn)\b[^\n]{0,30}\b(?:back|double|twice)\b",
    r"(?i)\bjobs?\b[^\n]{0,40}\d[\d,]{1,8}\s*(?:thb|baht|usd|dollars|บาท)?\s*(?:per|a|/)\s*(?:day|hour)\b",
    r"(?i)\bjobs?\b[^\n]{0,120}\b(?:add|contact|message|text)\s+(?:my\s+|me\s+on\s+|us\s+on\s+|our\s+)(?:whatsapp|telegram|line)\b",
    r"(?i)\bwe\s+are\s+hiring\b|\bno\s+experience\s+(?:needed|required)\b|\brecruiter\s+from\b",
    r"(?i)\b(?:simple|easy|flexible)\s+(?:online\s+|remote\s+|part[- ]?time\s+)?(?:job|work|tasks?)\b",
    r"รับสมัครงานออนไลน์|ทำงานที่บ้าน|รายได้เสริม|กดรับออเดอร์|กดไลก์|รายได้วันละ|งานพาร์ทไทม์|ลงทุนกำไรสูง|การันตีผลตอบแทน|ปันผลรายวัน",
    r"(?i)\b(?:trabajo\s+desde\s+casa|ingresos\s+diarios|ganancias\s+garantizadas)\b",
    r"(?:居家办公|兼职刷单|日赚上千|高额返利|稳赚不赔|在宅ワーク|副業|日給)"
]

# 10. Social Media, Copyright & Deletion Threats
COPYRIGHT_PATTERNS = [
    r"(?i)\b(?:copyright\s+(?:infringement|violation|strike))\b",
    r"(?i)\b(?:page\s+(?:(?:is\s+)?scheduled\s+for\s+deletion|will\s+be\s+(?:disabled|deleted|unpublished)))\b",
    r"(?i)\b(?:appeal\s+(?:now|here|within)|submit\s+an\s+appeal)\b",
    r"(?i)\b(?:community\s+standards|terms\s+of\s+service\s+violation)\b"
]

# 11. Family Impersonation / "Hi Mum / Lost Phone" Emergency Scams
FAMILY_IMPERSONATION_PATTERNS = [
    r"(?i)\b(?:hi\s+(?:mum|mom|dad|grandma|grandpa)|hello\s+(?:mum|mom|dad))\b.{0,200}?\b(?:lost\s+my\s+phone|dropped\s+(?:my\s+)?phone|broke\s+my\s+phone|new\s+number|save\s+this|whatsapp|pay|bill|money|transfer|help)\b",
    r"(?i)\b(?:lost\s+my\s+phone|dropped\s+(?:my\s+)?phone|broke\s+my\s+phone|this\s+is\s+my\s+new\s+number|save\s+this\s+number|text\s+me\s+on\s+whatsapp)\b",
    r"(?i)\b(?:can|could)\s+you\s+(?:pay|transfer|send|lend)\s+(?:me\s+)?(?:a|this|some)?\s*(?:bill|money|cash)\b",
    r"(?i)\b(?:hi|hello|hey)\s+(?:mum|mom|dad|grandma|grandpa)\b.{0,160}\b(?:can|could)\s+you\s+(?:pay|transfer|send|lend)\b",
    r"(?i)\b(?:my\s+phone\s+(?:broke|is\s+broken|died|got\s+stolen|was\s+stolen)|using\s+(?:a|my)\s+friend'?s(?:\s+phone)?)\b",
    r"(?i)\b(?:don'?t|do\s+not|can'?t)\s+call\b.{0,40}\b(?:mic|microphone|speaker|screen|phone)\b",
    r"(?i)\b(?:need\s+(?:urgent\s+)?(?:money|help\s+with\s+a\s+bill)(?:\s+urgently)?|locked\s+out\s+of\s+my\s+bank)\b",
    r"(?:จำลูกได้ไหม|แม่จ๋า|พ่อจ๋า).{0,200}?(?:โทรศัพท์พัง|โทรศัพท์ตกน้ำ|เบอร์ใหม่|ช่วยโอน|ยืมเงิน|เงินด่วน)",
    r"โทรศัพท์พัง|โทรศัพท์ตกน้ำ|เบอร์ใหม่ลูก|นี่เบอร์ใหม่|ช่วยโอนเงินให้หน่อย|ขอยืมเงินด่วน|โอนเงินเข้าบัญชีนี้ก่อน"
]

# 12. One-time-code / password hand-over requests (no legitimate service asks for these)
OTP_SHARE_PATTERNS = [
    r"(?i)\b(?:tell|give|send|share|provide|read|forward)\s+(?:to\s+)?(?:us\s+|me\s+)?(?:the\s+|your\s+)?(?:otp|one[- ]time\s+(?:password|passcode|code|pin)|verification\s+code|security\s+code|\d[- ]digit\s+code)\b",
    r"(?i)\breply\s+with\s+(?:your|the)\s+(?:password|pin|otp|code|card\s+number|cvv)\b",
    r"(?i)\b(?:what\s+is|what's)\s+the\s+code\s+(?:we|i)\s+(?:just\s+)?sent\b",
    r"(?:แจ้ง|บอก|ส่ง)\s*(?:รหัส)?\s*otp|ขอ\s*(?:รหัส)?\s*otp|ส่งรหัส(?:ยืนยัน|\s*otp)?(?:มา|ให้)|ขอรหัสยืนยัน",
    r"(?:请提供验证码|把验证码发给|認証コードを教えて)"
]

# 13. Gift-card / prepaid-code payment requests (boss or relative "in a meeting")
GIFT_CARD_PATTERNS = [
    r"(?i)\b(?:buy|purchase|pick\s+up|grab)\b.{0,30}\bgift\s*cards?\b",
    r"(?i)\bgift\s*cards?\b.{0,80}\b(?:codes?|scratch|photo|picture|pictures|pins?)\b",
    r"(?i)\b(?:itunes|google\s+play|razer\s+gold)\s+(?:gift\s*)?cards?\b",
    r"(?i)\b(?:in\s+a\s+meeting|can'?t\s+talk\s+(?:right\s+)?now|cannot\s+take\s+calls?)\b",
    r"ซื้อบัตรของขวัญ|บัตรเติมเงิน.{0,20}รหัส|ซื้อบัตร.{0,10}(?:ส่งรหัส|ถ่ายรูป)"
]

# 14. Blackmail / sextortion / "your device was hacked" extortion
EXTORTION_PATTERNS = [
    r"(?i)\b(?:recorded|filmed|captured)\s+(?:a\s+video\s+of\s+)?you\b",
    r"(?i)\b(?:webcam|your\s+camera|intimate|explicit|embarrassing|compromising)\b.{0,140}\b(?:videos?|footage|photos?|recordings?)\b",
    r"(?i)\b(?:send|share|publish|release|leak)\s+(?:the\s+|this\s+|your\s+)?(?:videos?|footage|photos?|recordings?)\s+to\s+(?:all\s+)?(?:of\s+)?your\s+(?:contacts|friends|family|colleagues)",
    r"(?i)\b(?:hacked|full\s+access\s+to|infected)\s+your\s+(?:device|computer|phone|email|account|system)\b",
    r"(?i)\b(?:bitcoin|btc|usdt|monero|crypto)\b.{0,60}\b(?:wallet|address)\b",
    r"คลิปหลุด|ปล่อยคลิป|แบล็กเมล|ประจาน.{0,20}(?:คลิป|รูป)"
]

# 15. Remote-control app / sideloaded app installation (bank-drain malware)
REMOTE_ACCESS_PATTERNS = [
    r"(?i)\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid|remote\s+(?:access|desktop|control))\b",
    r"(?i)\b(?:install|download)\s+(?:this|the|our)\s+(?:new\s+)?(?:app|apk|application|software|update)\b",
    r"(?i)\bshare\s+your\s+screen\b|\.apk\b",
    r"ติดตั้งแอป|ดาวน์โหลดแอป|โหลดแอป|ควบคุมเครื่อง|แชร์หน้าจอ|รีโมท(?:เครื่อง|มือถือ)"
]

# 16. Payment demands: unpaid toll / fee / fine with a penalty for delay
PAYMENT_DEMAND_PATTERNS = [
    r"(?i)\b(?:unpaid|outstanding|overdue)\s+(?:toll|balance|fee|fine|invoice|bill|tax|amount)\b",
    r"(?i)\bto\s+avoid\s+(?:a\s+|an\s+)?(?:late\s+fees?|penalt(?:y|ies)|suspension|legal\s+action|additional\s+charges|disconnection)\b",
    r"(?i)\bpay\s+(?:now|immediately|today|here)\b",
    r"(?i)\b(?:payment[\s_]+(?:(?:was|has|is)\s+(?:been\s+)?)?(?:declined|overdue|failed|unsuccessful|processing\s+error))\b",
    r"(?i)\bsend\s+(?:\$\s*\d[\d,]*\s+in\s+)?(?:cryptocurrency|bitcoin|btc|usdt|a\s+wire\s+transfer|money\s+via)\b",
    r"ค้างชำระ|ค่าปรับ|ชำระทันที|ชำระภายใน|ถูกตัด(?:ไฟ|น้ำ|สัญญาณ)|โอนเงิน(?:ทันที|ภายใน|เพื่อตรวจสอบ)|ต้องโอนเงิน",
    r"(?:逾期未缴|立即缴费|滞纳金|未払い料金|至急お支払い)"
]

# 17. Instant loans, tax refunds and other advance-fee lures
LOAN_REFUND_PATTERNS = [
    r"เงินกู้(?:ด่วน)?|สินเชื่อ(?:ด่วน|ส่วนบุคคล|อนุมัติไว)?|อนุมัติ(?:ทันที|ด่วน|วงเงิน)|ดอกเบี้ยต่ำ|วงเงินกู้|ไม่ต้องค้ำประกัน|ไม่เช็คบูโร",
    r"เงินคืนภาษี|คืนภาษี|ยื่นแบบภาษี",
    r"(?i)\b(?:instant|pre[- ]?approved|guaranteed)\s+loan\b|\bloan\s+(?:approved|offer)\b|\bno\s+credit\s+check\b",
    r"(?i)\btax\s+refund\b.{0,60}\b(?:claim|pending|eligible|verify|confirm)\b",
    r"(?i)\b(?:processing|release|advance|activation)\s+fee\b",
    r"(?:快速贷款|低息贷款|退税通知|融資のご案内|還付金)"
]

# 18. Fake virus warnings that lead to a "support" number or a download
VIRUS_ALERT_PATTERNS = [
    r"(?i)\b(?:computer|pc|laptop|device|phone|windows|mac|system|browser)\b[^.!?\n]{0,50}?\b(?:infected|hacked|compromised|corrupted)\b",
    r"(?i)\b(?:\d{1,3}|multiple|several|dangerous|serious)\s+(?:viruses|virus|threats|trojans?|malware|spyware)\b",
    r"(?i)\b(?:virus|malware|trojan|spyware)\s+(?:was\s+|has\s+been\s+|alert|detected|found|warning|infection)",
    r"(?:คอมพิวเตอร์|โทรศัพท์|เครื่อง|อุปกรณ์)(?:ของคุณ|ของท่าน)?[^.!?\n]{0,20}?(?:ติดไวรัส|ถูกแฮ[กค])|ตรวจพบไวรัส",
]

# Words showing the reader personally is being told to act (turns a mention into a threat)
DEMAND_CONTEXT_REGEX = re.compile(
    r"(?i)\b(?:you|your|pay|transfer|send|call|contact|immediately|within\s+\d+)\b"
    r"|ท่าน|คุณ|โอน|ชำระ|ติดต่อ|ทันที|ภายใน|您|你|あなた|お客様"
)

# Comprehensive Phone Number Regex (Supports US, International, and Thai formats)
PHONE_REGEX = re.compile(
    r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)|"  # US/Intl 10-digit
    r"(?<!\d)(?:\+?66[-.\s]?|0)[1-9]\d{0,2}[-.\s]?\d{3}[-.\s]?\d{3,4}(?!\d)"  # Thai Mobile & Landline
)

# Email regex
EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,10}\b")

# Multilingual Currency Regex (USD, EUR, GBP, THB/Baht)
CURRENCY_REGEX = re.compile(
    r"(?:\$\s*\d{1,4}(?:,\d{3})*(?:\.\d{2})?|\b\d{1,4}(?:\.\d{2})?\s*(?:usd|eur|gbp)\b|"
    r"฿\s*\d+(?:,\d{3})*(?:\.\d{2})?|\b\d+(?:,\d{3})*(?:\.\d{2})?\s*(?:บาท|thb)\b)",
    re.IGNORECASE
)

_URL_HINT_REGEX = re.compile(r"(?i)h(?:tt|xx)ps?://|www\.|\b[a-z0-9-]{1,63}\.(?:com|net|org|xyz|top|cc|co|io|me|ly|th|info|app|dev|shop|online|site|link|icu|cfd)\b")


_FEE_CUE_REGEX = re.compile(r"(?i)\b(?:processing|release|advance|activation)\s+fee\b")

# Sentence boundaries for pasted text: Western punctuation followed by a space and a new sentence,
# or full-width CJK punctuation. Thai has no sentence punctuation and is split by line only.
_SENTENCE_BOUNDARY = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'“¿¡(\u0080-\uffff]|https?://|www\.)|(?<=[。！？])\s*(?=\S)")
_ABBREVIATION_END = re.compile(r"(?i)(?:^|\s)(?:mr|mrs|ms|dr|prof|st|no|vs|inc|ltd|co|dept|approx|[a-z])\.$")


def split_sentences(text: str) -> List[str]:
    """Splits pasted text into lines and sentences for sentence-by-sentence results (FR-TXT-04)."""
    sentences: List[str] = []
    for line in text.split("\n"):
        pending = ""
        for part in _SENTENCE_BOUNDARY.split(line):
            pending = f"{pending} {part}".strip()
            if len(pending) < 4 or _ABBREVIATION_END.search(pending):
                continue  # too short, or 'Dr.' / 'No.': belongs with what follows
            sentences.append(pending)
            pending = ""
        if pending:
            sentences.append(pending)
    return sentences


# "Never share your code", "ห้ามบอกรหัส OTP": advice against the very thing that the patterns look for
_ADVICE_AGAINST = re.compile(
    r"(?i)(?:\b(?:never|not|don[’'`]?t|won[’'`]?t|cannot|can[’'`]?t)\s+(?:(?:ever|please|ask|asks|you|to|for|reply|or)\s+){0,5}"
    r"|(?:ห้าม|อย่า|ไม่ควร|ไม่มีนโยบาย|จะไม่|ไม่เคย|ไม่มีการ)\s*(?:ท่าน|คุณ|ให้|ขอให้|สอบถาม|ทำการ|มีการ){0,3}\s*"
    r"|(?:请勿|切勿|不要|不会)(?:向您)?)$"
)


def _without_safety_advice(text: str) -> str:
    """Blanks requests for a code or password that are only mentioned to warn the reader against them."""
    for pattern in OTP_SHARE_PATTERNS + CREDENTIAL_PATTERNS:
        for m in re.finditer(pattern, text, re.IGNORECASE):
            if _ADVICE_AGAINST.search(text[max(0, m.start() - 60):m.start()]):
                text = text[:m.start()] + " " * (m.end() - m.start()) + text[m.end():]
    return text


_CANCEL_ONLY = re.compile(r"(?i)to\s+cancel")


def _has_billing_claim(invoice_hits: List[str], text: str) -> bool:
    """'To cancel' alone also ends a reminder for a dentist or a dinner; a fake invoice names a charge as well."""
    return (
        any(not _CANCEL_ONLY.fullmatch(hit.strip()) for hit in invoice_hits) or bool(CURRENCY_REGEX.search(text))
        or bool(re.search(r"(?i)\bto\s+cancel\s+(?:(?:the|this|your)\s+)?(?:charge|payment|order|purchase|subscription|transaction|renewal)\b", text))
    )


def _only_fee_cue(text: str) -> bool:
    """True when the loan archetype matched nothing but a 'processing fee' style phrase."""
    without_fee = _FEE_CUE_REGEX.sub(" ", text)
    return bool(_FEE_CUE_REGEX.search(text)) and not _match_any(LOAN_REFUND_PATTERNS, without_fee)


def _match_any(patterns: List[str], text: str) -> List[str]:
    """Returns every cue string matched by any pattern in the list."""
    matches = []
    for pat in patterns:
        m = re.findall(pat, text, re.IGNORECASE)
        if m:
            for item in m:
                matches.append(item[0] if isinstance(item, tuple) else item)
    return matches


def _distinct_cues(patterns: List[str], text: str) -> int:
    """Counts how many *different* cues of an archetype appear (repeats of one cue count once)."""
    cues = set()
    for idx, pat in enumerate(patterns):
        for m in re.finditer(pat, text, re.IGNORECASE):
            cues.add((idx, m.group(0).lower().strip()))
    return len(cues)


SUPPORTED_LANGUAGES = {
    "th": "Thai (ไทย)",
    "en": "English",
    "es": "Spanish (Español)",
    "fr": "French (Français)",
    "de": "German (Deutsch)",
    "zh": "Chinese (中文)",
    "ja": "Japanese (日本語)"
}

UNSUPPORTED_SCRIPTS = {
    "ru": ("Russian (Русский)", r"[Ѐ-ӿ]"),
    "ko": ("Korean (한국어)", r"[가-힯ᄀ-ᇿ]"),
    "ar": ("Arabic (العربية)", r"[؀-ۿ]"),
    "hi": ("Hindi (हिन्दी)", r"[ऀ-ॿ]"),
    "he": ("Hebrew (עברית)", r"[֐-׿]"),
    "my": ("Burmese (မြန်မာ)", r"[က-႟]"),
    "km": ("Khmer (ភាសាខ្មែរ)", r"[ក-៿]"),
    "lo": ("Lao (ພາສາລາວ)", r"[຀-໿]"),
    # Only letters specific to Vietnamese (plain á/é/ñ/ü belong to supported languages)
    "vi": ("Vietnamese (Tiếng Việt)", r"[ạảầấậẩẫăằắặẳẵẹẻẽềếệểễịỉĩọỏồốộổỗơờớợởỡụủũưừứựửữỵỷỹđ]")
}

_LANG_STOPWORDS = {
    "es": {"el", "la", "los", "las", "de", "que", "su", "por", "para", "con", "una", "usted", "cuenta", "hola", "mañana", "aquí", "ha", "sido", "en"},
    "fr": {"le", "les", "des", "est", "votre", "vous", "pour", "avec", "une", "dans", "sur", "bonjour", "compte", "été", "nous", "au", "je", "que"},
    "de": {"der", "die", "das", "und", "ist", "ihr", "ihre", "sie", "nicht", "mit", "für", "ein", "eine", "konto", "wurde", "bitte", "zu", "werden"},
    "en": {"the", "and", "is", "your", "you", "to", "of", "for", "with", "this", "that", "has", "have", "been", "are", "will", "at", "in", "on", "we", "it"}
}


def _latin_word_scores(text: str) -> Dict[str, int]:
    words = re.findall(r"[a-zà-öø-ÿß]+", text.lower())
    return {lang: sum(1 for w in words if w in stop) for lang, stop in _LANG_STOPWORDS.items()}


def _detect_latin_language(text: str, scores: Dict[str, int]) -> Optional[str]:
    """Distinguishes Spanish / French / German from English using function words and diacritics."""
    s = dict(scores)
    low = text.lower()
    if re.search(r"[ñ¿¡]", low):
        s["es"] += 3
    if re.search(r"[çœêèàùâîô]", low):
        s["fr"] += 2
    if re.search(r"[äöß]", low):
        s["de"] += 3
    best = max(("es", "fr", "de"), key=lambda lang: s[lang])
    if s[best] >= 2 and s[best] > s["en"]:
        return best
    return None


def analyze_languages(text: str) -> Dict[str, Any]:
    """
    Evaluates language scripts in the text, determines whether the language
    is currently supported by Tellbait, and generates actionable user notices for unsupported languages.
    """
    detected_supported = []
    if re.search(r"[฀-๿]", text):
        detected_supported.append("th")
    if re.search(r"[぀-ヿ]", text):
        detected_supported.append("ja")
    if re.search(r"[一-鿿]", text):
        detected_supported.append("zh")
    if re.search(r"[a-zA-Z]", text):
        scores = _latin_word_scores(text)
        latin_lang = _detect_latin_language(text, scores)
        if latin_lang:
            detected_supported.append(latin_lang)
        if latin_lang is None or scores["en"] >= 2:
            detected_supported.append("en")

    detected_unsupported = []
    unsupp_chars = 0
    for code, (name, pattern) in UNSUPPORTED_SCRIPTS.items():
        count = len(re.findall(pattern, text, re.IGNORECASE))
        if count:
            detected_unsupported.append(name)
            unsupp_chars += count

    is_supported = True
    warning = None

    if detected_unsupported:
        supp_chars = len(re.findall(r"[a-zA-Z฀-๿一-鿿぀-ヿ]", text))
        if unsupp_chars > supp_chars or (not detected_supported and unsupp_chars > 0):
            is_supported = False
            unsupp_str = ", ".join(detected_unsupported)
            warning = (
                f"The text appears to be in an unsupported language ({unsupp_str}). "
                f"Tellbait currently supports Thai, English, Spanish, French, German, Chinese, and Japanese. "
                f"Automated scam detection accuracy for this language may be limited."
            )

    return {
        "detected_languages": detected_supported if detected_supported else (["en"] if not detected_unsupported else []),
        "is_language_supported": is_supported,
        "unsupported_languages": detected_unsupported,
        "language_warning": warning
    }


def detect_languages(text: str) -> List[str]:
    """Detects primary language scripts present in the text (backward compatible)."""
    return analyze_languages(text)["detected_languages"]


def _gov_is_threat(text: str) -> bool:
    """A police/court mention only counts as coercion when the reader is personally told to act."""
    return bool(DEMAND_CONTEXT_REGEX.search(text))


def _neutral(clean: str, box: Optional[Dict[str, float]], explanation: str) -> Dict[str, Any]:
    return {
        "sentence": clean,
        "is_phishing_cue": False,
        "category": "Neutral",
        "code": "NEUTRAL",
        "threat_level": "LOW",
        "weight": 0,
        "explanation": explanation,
        "box": box
    }


def classify_sentence(sentence: str, box: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
    """
    Classifies a single sentence or line of text across multiple languages.
    Determines threat category, per-line weight, and layman explanation (bilingual if Thai detected).
    """
    clean = plain_letters(sentence.strip())
    if len(clean) < 3:
        return _neutral(clean, box, "Standard informational text.")

    is_thai = bool(re.search(r"[฀-๿]", clean))
    low = clean.lower()
    requests = _without_safety_advice(clean)

    hits = {
        "gov": _match_any(GOV_POLICE_PATTERNS, clean),
        "extortion": _match_any(EXTORTION_PATTERNS, clean),
        "otp": _match_any(OTP_SHARE_PATTERNS, requests),
        "gift": _match_any(GIFT_CARD_PATTERNS, clean),
        "remote": _match_any(REMOTE_ACCESS_PATTERNS, clean),
        "virus": _match_any(VIRUS_ALERT_PATTERNS, clean),
        "family": _match_any(FAMILY_IMPERSONATION_PATTERNS, clean),
        "loan": _match_any(LOAN_REFUND_PATTERNS, clean),
        "invoice": _match_any(INVOICE_FINANCIAL_PATTERNS, clean),
        "cred": _match_any(CREDENTIAL_PATTERNS, requests),
        "storage": sorted(storage_cues(clean)),
        "sender": [f for f in check_sender(clean) if f["is_strong"]] if re.search(r"@|_|sender|ผู้ส่ง", low) else [],
        "delivery": _match_any(DELIVERY_PATTERNS, clean),
        "payment": _match_any(PAYMENT_DEMAND_PATTERNS, clean),
        "copyright": _match_any(COPYRIGHT_PATTERNS, clean),
        "urgency": _match_any(URGENCY_PATTERNS, clean),
        "vishing": _match_any(VISHING_PHONE_PATTERNS, clean),
        "prize": _match_any(PRIZE_PATTERNS, clean),
        "job": _match_any(JOB_CRYPTO_PATTERNS, clean),
        "cta": _match_any(CTA_PATTERNS, clean),
    }

    if not any(hits.values()):
        return _neutral(
            clean, box,
            "ข้อความทั่วไป ไม่พบรูปแบบหลอกลวง (No deceptive patterns detected)." if is_thai
            else "No deceptive language or threat patterns detected in this line."
        )

    def result(code, category, level, weight, expl):
        return {
            "sentence": clean, "is_phishing_cue": True, "category": category, "code": code,
            "threat_level": level, "weight": weight, "explanation": expl, "box": box
        }

    if hits["gov"] and _gov_is_threat(clean):
        return result(
            "GOV", "แอบอ้างหน่วยงานรัฐ / ตำรวจ (Authority Extortion)" if is_thai else "Government / Police Extortion Threat",
            "CRITICAL", 35,
            "แอบอ้างหน่วยงานรัฐ ตำรวจ หรือคดีฟอกเงินเพื่อข่มขู่ให้โอนเงินหรือตรวจสอบทรัพย์สิน" if is_thai
            else "Impersonates law enforcement, court subpoenas, or money laundering cases to intimidate victims into sending money."
        )
    if hits["extortion"]:
        return result(
            "EXTORTION", "ข่มขู่แบล็กเมล (Blackmail / Extortion)" if is_thai else "Blackmail / Extortion Threat",
            "CRITICAL", 35,
            "ข่มขู่ว่าจะเผยแพร่คลิปหรือข้อมูลส่วนตัวหากไม่จ่ายเงิน เป็นการแบล็กเมลที่มักไม่มีมูลความจริง" if is_thai
            else "Threatens to expose private videos or data unless you pay. These mass-mailed threats are almost always bluffs."
        )
    if hits["otp"]:
        return result(
            "OTP", "หลอกขอรหัส OTP (OTP / Code Theft)" if is_thai else "One-Time Code / Password Hand-Over Request",
            "CRITICAL", 35,
            "ขอให้แจ้งรหัส OTP หรือรหัสผ่าน ธนาคารและหน่วยงานจริงจะไม่ขอรหัสเหล่านี้เด็ดขาด" if is_thai
            else "Asks you to hand over a one-time code or password. No genuine bank or company ever asks for these."
        )
    if hits["gift"]:
        return result(
            "GIFT", "หลอกให้ซื้อบัตรของขวัญ (Gift Card Scam)" if is_thai else "Gift Card Payment Request",
            "CRITICAL", 30,
            "ขอให้ซื้อบัตรของขวัญหรือบัตรเติมเงินแล้วส่งรหัสให้ เป็นวิธีที่มิจฉาชีพใช้เพราะตามเงินคืนไม่ได้" if is_thai
            else "Asks you to buy gift cards and send the codes. Scammers use gift cards because the money cannot be recovered."
        )
    if hits["remote"]:
        return result(
            "REMOTE", "หลอกติดตั้งแอปควบคุมเครื่อง (Remote Access App)" if is_thai else "Remote Access / App Install Request",
            "CRITICAL", 30,
            "ชวนให้ติดตั้งแอปหรือแชร์หน้าจอ ซึ่งทำให้มิจฉาชีพควบคุมเครื่องและโอนเงินออกจากบัญชีได้" if is_thai
            else "Asks you to install an app or share your screen, which lets a stranger control your device and banking apps."
        )
    if hits["family"]:
        return result(
            "FAMILY", "แอบอ้างคนในครอบครัว (Family Impersonation Scam)" if is_thai else "Family Impersonation Scam ('Hi Mum / Lost Phone')",
            "HIGH", 25,
            "แอบอ้างเป็นบุคคลในครอบครัว แจ้งว่าโทรศัพท์พังหรือเปลี่ยนเบอร์ใหม่เพื่อขอยืมเงินฉุกเฉิน" if is_thai
            else "Impersonates a family member claiming a damaged phone or new number to request emergency money transfer."
        )
    if hits["loan"] and hits["delivery"] and _only_fee_cue(clean):
        hits["loan"] = []  # a parcel fee, not a loan
    if hits["loan"] or (hits["invoice"] and _has_billing_claim(hits["invoice"], clean) and (hits["vishing"] or hits["urgency"] or "cancel" in low or "ยกเลิก" in clean)):
        return result(
            "INVOICE", "หลอกแจ้งหนี้ / สินเชื่อปลอม (Fake Invoice & Loan Scam)" if is_thai else "Fake Invoice / Financial Scam",
            "CRITICAL", 30,
            "อ้างว่ามีการตัดเงิน ต่ออายุบริการ หรือหลอกอนุมัติเงินกู้ด่วน/คืนภาษี เพื่อให้รีบติดต่อหรือโอนเงิน" if is_thai
            else "Claims an unauthorized charge, loan approval, or tax refund to lure you into calling or disputing payment."
        )
    if hits["cred"]:
        return result(
            "CRED", "หลอกขโมยข้อมูลส่วนบุคคล (Credential Theft Trap)" if is_thai else "Credential Theft Trap",
            "CRITICAL", 25,
            "หลอกให้กรอกรหัสผ่าน ขอรหัส OTP หรือยืนยันตัวตนเพื่อขโมยบัญชี" if is_thai
            else "Prompts for secret passwords, identity verification, or sign-in credentials."
        )
    if hits["sender"]:
        finding = hits["sender"][0]
        return result("SENDER", finding["title_th"] if is_thai else finding["title"], "HIGH", finding["weight"], finding["explanation"])
    if storage_lure_weight(set(hits["storage"])) >= 20:
        return result(
            "STORAGE", "หลอกเรื่องพื้นที่คลาวด์ / ต่ออายุสมาชิก (Cloud Storage Scam)" if is_thai else "Cloud Storage / Renewal Lure",
            "HIGH", 20,
            "อ้างว่ารูปภาพหรือไฟล์จะถูกลบ หรือต่ออายุไม่สำเร็จ เพื่อให้รีบกรอกข้อมูลบัตร" if is_thai
            else "Says that your files will be lost or a renewal failed, so that you hurry to a payment page."
        )
    if hits["delivery"]:
        return result(
            "DELIVERY", "หลอกพัสดุตกค้าง (Delivery Smishing)" if is_thai else "Parcel Delivery Phishing (Smishing)",
            "HIGH", 25,
            "แอบอ้างว่าพัสดุตกค้าง หรือให้ชำระค่าธรรมเนียม เพื่อหลอกเอาข้อมูลบัตรเครดิตหรือดูดเงิน" if is_thai
            else "Uses fake postal or parcel delivery status to lure you into paying fees or sharing personal data."
        )
    if hits["copyright"]:
        return result(
            "COPYRIGHT", "ข่มขู่ปิดบัญชี / ลิขสิทธิ์ (Account Deletion Extortion)" if is_thai else "Account Deletion / Copyright Extortion",
            "HIGH", 25,
            "ข่มขู่ว่าจะปิดเพจหรือระงับบัญชีหากไม่กดยื่นอุทธรณ์ทันที" if is_thai
            else "Threatens immediate social media or account termination unless you submit an appeal."
        )
    if hits["virus"]:
        return result(
            "VIRUS", "แจ้งเตือนไวรัสปลอม (Fake Virus Alert)" if is_thai else "Virus Warning",
            "HIGH", 20,
            "อ้างว่าเครื่องติดไวรัสเพื่อให้โทรหรือติดตั้งโปรแกรม ให้สแกนด้วยโปรแกรมป้องกันไวรัสของคุณเอง" if is_thai
            else "Says that your device is infected so that you call a number or install something. Scan it with your own antivirus instead."
        )
    if hits["payment"]:
        return result(
            "PAYMENT", "เร่งรัดให้ชำระเงิน (Payment Demand)" if is_thai else "Payment Demand / Unpaid Fee Notice",
            "HIGH", 20,
            "อ้างยอดค้างชำระหรือค่าปรับและเร่งให้โอนเงิน ควรตรวจสอบกับหน่วยงานโดยตรงก่อนจ่าย" if is_thai
            else "Claims an unpaid fee, toll or fine and pushes you to pay quickly. Check with the organisation directly first."
        )
    if hits["urgency"]:
        return result(
            "URGENCY", "การเร่งรัดและข่มขู่ (Urgent Coercion & Panic)" if is_thai else "Urgent Coercion & Panic Induction",
            "HIGH", 20,
            "สร้างความตื่นตระหนกและกำหนดเวลากระชั้นชิด เพื่อบีบให้รีบทำตามโดยไม่ทันตรวจสอบ" if is_thai
            else "Creates artificial panic and tight deadlines to rush you into acting without verifying."
        )
    if hits["prize"]:
        return result(
            "PRIZE", "หลอกแจกรางวัล / แต้มสะสม (Fake Prize & Points Lure)" if is_thai else "Fake Prize / Survey Lure",
            "HIGH", 20,
            "อ้างแต้มสะสมใกล้หมดอายุ หรือผู้โชคดีได้รับรางวัล เพื่อหลอกให้กดลิงก์" if is_thai
            else "Promises unsolicited lottery prizes, expiring points, or gift cards to harvest personal details."
        )
    if hits["job"]:
        return result(
            "JOB", "งานออนไลน์ / ลงทุนหลอกลวง (Job & Investment Scam)" if is_thai else "Job / Investment Scheme",
            "HIGH", 20,
            "หลอกชวนทำงานที่บ้าน กดรับออเดอร์ หรือผลตอบแทนรายวันเกินจริง" if is_thai
            else "Offers unrealistic income or guaranteed investment returns, or directs you to private messaging groups."
        )
    if hits["vishing"]:
        return result(
            "VISHING", "หลอกให้โทรกลับ (Support Vishing Trap)" if is_thai else "Support Helpline / Vishing Trap",
            "HIGH", 20,
            "ระบุเบอร์โทรศัพท์ให้โทรติดต่อเจ้าหน้าที่ เพื่อหลอกลวงผ่านแก๊งคอลเซ็นเตอร์" if is_thai
            else "Prompts you to call an unverified support telephone number to resolve a fake charge or alert."
        )
    if hits["cta"] and (_URL_HINT_REGEX.search(clean) or re.search(r"แอดไลน์|@line|lin\.ee|ทักไลน์", low)):
        return result(
            "CTA", "ลิงก์อันตราย / แอดไลน์ปลอม (Phishing Link / LINE Trap)" if is_thai else "Phishing Call-to-Action Link",
            "HIGH", 15,
            "ชักชวนให้คลิกลิงก์ภายนอก หรือแอด LINE ปลอมเพื่อหลอกลวงต่อ" if is_thai
            else "Urges you to follow an unverified link or contact scammers via messaging app."
        )
    if hits["storage"] and hits["storage"] != ["nameless_provider"]:
        return result(
            "STORAGE", "แจ้งเตือนพื้นที่เก็บข้อมูลหรือการชำระเงิน (Storage / Billing Notice)" if is_thai else "Storage / Billing Notice",
            "MEDIUM", 10,
            "ผู้ให้บริการจริงก็ส่งข้อความแบบนี้ ควรเปิดแอปหรือเว็บไซต์ของผู้ให้บริการเอง ไม่ใช่จากลิงก์ในข้อความ" if is_thai
            else "Genuine services send this too. Check it in the service's own app or website, not through the message."
        )
    if hits["gov"] or hits["invoice"]:
        return result(
            "MENTION", "ข้อความน่าสงสัย (Suspicious Communication)" if is_thai else "Billing / Authority Mention",
            "MEDIUM", 10,
            "กล่าวถึงใบแจ้งหนี้หรือหน่วยงานรัฐ ควรตรวจสอบอย่างละเอียดหากมีการขอให้ดำเนินการ" if is_thai
            else "Mentions a bill or an authority. Harmless on its own, but verify independently if it asks you to act."
        )
    return _neutral(
        clean, box,
        "ข้อความทั่วไป ไม่พบรูปแบบหลอกลวง (No deceptive patterns detected)." if is_thai
        else "No deceptive language or threat patterns detected in this line."
    )


# ------------------------------------------------------------------------------
# Message-level archetype scoring
#   key -> (patterns, weight for one cue, weight for 2+ distinct cues, indicator code,
#           English title, Thai title, English explanation, sentence code used for box lookup)
# ------------------------------------------------------------------------------
_ARCHETYPES: List[Tuple[str, List[str], int, int, str, str, str, str]] = [
    ("extortion", EXTORTION_PATTERNS, 25, 60, "IND_BLACKMAIL_EXTORTION",
     "Blackmail / Extortion Threat", "ข่มขู่แบล็กเมล (Blackmail / Extortion)",
     "The message threatens to expose private videos, photos or data unless you pay. These threats are mass-mailed and almost always bluffs; do not pay."),
    ("otp", OTP_SHARE_PATTERNS, 55, 55, "IND_OTP_SHARING_REQUEST",
     "Asks You to Hand Over a Code or Password", "หลอกขอรหัส OTP (OTP / Code Theft)",
     "The message asks you to tell, send or reply with a one-time code or password. Genuine banks and services never ask for these."),
    ("gift", GIFT_CARD_PATTERNS, 30, 55, "IND_GIFT_CARD_REQUEST",
     "Gift Card Payment Request", "หลอกให้ซื้อบัตรของขวัญ (Gift Card Scam)",
     "The sender wants you to buy gift cards and send the codes. This is a classic impersonation scam because gift-card money cannot be recovered."),
    ("remote", REMOTE_ACCESS_PATTERNS, 30, 50, "IND_REMOTE_ACCESS_TOOL",
     "Remote-Control App / Install Request", "หลอกติดตั้งแอปควบคุมเครื่อง (Remote Access App)",
     "The message asks you to install an app or share your screen. That gives a stranger control of your device and banking apps."),
    ("virus", VIRUS_ALERT_PATTERNS, 25, 40, "IND_FAKE_VIRUS_ALERT",
     "Fake Virus Alert", "แจ้งเตือนไวรัสปลอม (Fake Virus Alert)",
     "Says that your device is infected and tells you to call, click or install something. Real virus warnings come from your own antivirus program, never with a phone number."),
    ("family", FAMILY_IMPERSONATION_PATTERNS, 35, 60, "IND_FAMILY_IMPERSONATION",
     "Family Impersonation / Emergency Phone Scam", "แอบอ้างคนในครอบครัว (Family Impersonation Scam)",
     "Contains conversational cues claiming a lost phone or new number from family, typical of emergency fund transfer scams ('Hi Mum / Hi Dad')."),
    ("loan", LOAN_REFUND_PATTERNS, 30, 50, "IND_LOAN_REFUND_LURE",
     "Instant Loan / Refund Lure", "หลอกแจ้งหนี้ / สินเชื่อปลอม (Fake Invoice & Loan Scam)",
     "Promises an instant loan, tax refund or payout. These lures end with a demand for an up-front fee or your banking details."),
    ("credential", CREDENTIAL_PATTERNS, 25, 35, "IND_CREDENTIAL_FORM",
     "Password / Credential Request", "หลอกขโมยรหัสผ่านและข้อมูลส่วนตัว (Credential Harvesting)",
     "The content prompts for your confidential login password, PIN or identity details. Scammers use fake forms to steal accounts."),
    ("delivery", DELIVERY_PATTERNS, 25, 35, "IND_DELIVERY_SMISHING",
     "Fake Parcel Delivery Problem", "หลอกพัสดุตกค้าง (Delivery Smishing)",
     "Claims a parcel is stuck because of an address problem or unpaid fee. Couriers do not collect fees or addresses through texted links."),
    ("payment", PAYMENT_DEMAND_PATTERNS, 20, 30, "IND_PAYMENT_DEMAND",
     "Payment Demand With Penalty", "เร่งรัดให้ชำระเงิน (Payment Demand)",
     "Claims an unpaid toll, fee or fine and pushes you to pay quickly to avoid a penalty."),
    ("copyright", COPYRIGHT_PATTERNS, 25, 35, "IND_ACCOUNT_DELETION_THREAT",
     "Account Deletion / Copyright Threat", "ข่มขู่ปิดเพจหรือบัญชี (Account Deletion Threat)",
     "Threatens that your page or account will be removed unless you submit an appeal through their link."),
    ("urgency", URGENCY_PATTERNS, 20, 25, "IND_URGENCY_PRESSURE",
     "Urgent Pressure / Threat Tactics", "การเร่งรัดและข่มขู่ (Urgent Coercion & Pressure)",
     "The message demands immediate action or threatens account suspension. Scammers create artificial urgency so you act before verifying."),
    ("prize", PRIZE_PATTERNS, 25, 40, "IND_REWARD_LURE",
     "Unsolicited Prize or Giveaway Lure", "หลอกแจกรางวัล / แต้มหมดอายุ (Prize / Points Lure)",
     "The message promises prizes, gift cards, or cash payouts to lure you into sharing personal or financial details."),
    ("job", JOB_CRYPTO_PATTERNS, 30, 55, "IND_TASK_JOB_SCAM",
     "Fake Job / Investment Scheme", "งานออนไลน์ / หลอกลงทุน (Work-From-Home / Task Scheme)",
     "Offers unrealistic daily income, product-rating tasks or guaranteed investment returns to lure you into advance-fee schemes or private messaging traps."),
]

_SENTENCE_CODE_FOR = {
    "extortion": "EXTORTION", "otp": "OTP", "gift": "GIFT", "remote": "REMOTE", "virus": "VIRUS", "family": "FAMILY",
    "loan": "INVOICE", "credential": "CRED", "delivery": "DELIVERY", "payment": "PAYMENT",
    "copyright": "COPYRIGHT", "urgency": "URGENCY", "prize": "PRIZE", "job": "JOB",
    "gov": "GOV", "invoice": "INVOICE", "vishing": "VISHING", "cta": "CTA", "storage": "STORAGE"
}


def analyze_text_semantics(
    full_text: str,
    ocr_tokens: List[Dict[str, Any]],
    ocr_lines: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """
    Comprehensive multilingual text classification:
    1. Segments text into lines & sentences across languages.
    2. Classifies every sentence with threat tags and coordinates.
    3. Scores each scam archetype once for the whole message and computes a text phishing score (0-100).
    """
    clean_full = plain_letters((full_text or "").strip())
    lang_info = analyze_languages(clean_full)
    detected_langs = lang_info["detected_languages"]
    is_thai = "th" in detected_langs
    low_full = clean_full.lower()
    request_text = _without_safety_advice(clean_full)

    # 1. Break down into sentence/line segments
    segments = []
    if ocr_lines and len(ocr_lines) > 0:
        for line_item in ocr_lines:
            t = (line_item.get("text") or "").strip()
            if t:
                segments.append({"text": t, "box": line_item.get("box")})
    else:
        for s in re.split(r"(?:\\n|\n)+|(?<=[.!?])\s+", clean_full):
            s_clean = s.strip()
            if s_clean:
                segments.append({"text": s_clean, "box": None})

    # 2. Classify each segment
    sentence_classifications = []
    phishing_sentences = []
    highlight_boxes = []
    for seg in segments:
        classified = classify_sentence(seg["text"], seg.get("box"))
        sentence_classifications.append(classified)
        if classified["is_phishing_cue"]:
            phishing_sentences.append(classified)
            if classified.get("box"):
                highlight_boxes.append(classified["box"])

    def evidence_for(key: str, patterns: Optional[List[str]] = None) -> Tuple[Optional[Dict[str, float]], Optional[str]]:
        """Finds the on-screen line that best supports an archetype (for the highlight box and quote)."""
        code = _SENTENCE_CODE_FOR.get(key)
        for s in phishing_sentences:
            if s.get("code") == code:
                return s.get("box"), s.get("sentence")
        if patterns:
            for s in sentence_classifications:
                if _match_any(patterns, s["sentence"]):
                    return s.get("box"), s.get("sentence")
        return None, None

    # Extract Contact Entities (Multilingual & Thai)
    phone_numbers = list(dict.fromkeys(PHONE_REGEX.findall(clean_full)))
    emails_found = list(dict.fromkeys(EMAIL_REGEX.findall(clean_full)))
    amounts_found = list(dict.fromkeys(CURRENCY_REGEX.findall(clean_full)))
    has_link = bool(_URL_HINT_REGEX.search(clean_full))

    # Global pattern analysis across the full text
    urgency_hits = _match_any(URGENCY_PATTERNS, clean_full)
    cred_hits = _match_any(CREDENTIAL_PATTERNS, request_text)
    invoice_hits = _match_any(INVOICE_FINANCIAL_PATTERNS, clean_full)
    delivery_hits = _match_any(DELIVERY_PATTERNS, clean_full)
    vishing_hits = _match_any(VISHING_PHONE_PATTERNS, clean_full)
    prize_hits = _match_any(PRIZE_PATTERNS, clean_full)
    gov_hits = _match_any(GOV_POLICE_PATTERNS, clean_full)
    job_hits = _match_any(JOB_CRYPTO_PATTERNS, clean_full)
    copyright_hits = _match_any(COPYRIGHT_PATTERNS, clean_full)
    family_hits = _match_any(FAMILY_IMPERSONATION_PATTERNS, clean_full)
    cta_hits = _match_any(CTA_PATTERNS, clean_full)
    loan_hits = _match_any(LOAN_REFUND_PATTERNS, clean_full)
    otp_hits = _match_any(OTP_SHARE_PATTERNS, request_text)
    gift_hits = _match_any(GIFT_CARD_PATTERNS, clean_full)
    extortion_hits = _match_any(EXTORTION_PATTERNS, clean_full)
    remote_hits = _match_any(REMOTE_ACCESS_PATTERNS, clean_full)
    payment_hits = _match_any(PAYMENT_DEMAND_PATTERNS, clean_full)

    gov_threat = bool(gov_hits) and _gov_is_threat(clean_full)
    callback_requested = bool(
        vishing_hits or
        (phone_numbers and re.search(r"(?i)\b(?:call|cancel|support|refund|dispute)\b|ติดต่อ|โทร", clean_full))
    )
    invoice_trap = bool(invoice_hits) and _has_billing_claim(invoice_hits, clean_full) and (callback_requested or "cancel" in low_full or "ยกเลิก" in clean_full or bool(urgency_hits))

    # 3. Score each archetype once
    findings: List[Dict[str, Any]] = []
    detected_threats: List[str] = []

    def add_finding(key, code, weight, title_en, title_th, explanation, patterns=None, strong=True):
        box, quote = evidence_for(key, patterns)
        findings.append({
            "key": key, "code": code, "weight": weight,
            "title": title_en,
            "category": title_th if is_thai else title_en,
            "explanation": explanation,
            "quote": quote, "box": box, "is_strong": strong
        })
        detected_threats.append(title_th if is_thai else title_en)

    if gov_threat:
        add_finding(
            "gov", "IND_GOV_AUTHORITY_EXTORTION", 60,
            "Government / Police Extortion Threat", "แอบอ้างเจ้าหน้าที่รัฐ / ตำรวจ (Authority Extortion)",
            "Cites police warrants, court summons, or money laundering charges to panic you into transferring funds for 'clearing' or 'verification'. Real police never ask for transfers by message.",
            GOV_POLICE_PATTERNS
        )
    elif gov_hits:
        add_finding(
            "gov", "IND_AUTHORITY_MENTION", 10,
            "Mentions Police / Court Matters", "กล่าวถึงหน่วยงานรัฐ / ตำรวจ (Authority Mention)",
            "The text mentions police, courts or legal action but does not direct you personally to pay or act.",
            GOV_POLICE_PATTERNS, strong=False
        )

    for key, patterns, w_one, w_many, code, title_en, title_th, expl in _ARCHETYPES:
        cues = _distinct_cues(patterns, request_text if key in ("otp", "credential") else clean_full)
        if cues == 0:
            continue
        # News and advice about viruses is ordinary; a warning that wants a call or a click is not
        if key == "virus" and not (callback_requested or cta_hits or remote_hits or has_link):
            continue
        # A lone "in a meeting" / "bitcoin wallet" style cue is too weak to stand on its own
        if key == "gift" and not re.search(r"(?i)gift\s*card|บัตรของขวัญ|บัตรเติมเงิน|itunes|google\s+play", clean_full):
            continue
        if key == "loan" and _only_fee_cue(clean_full):
            add_finding(
                "fee", "IND_ADVANCE_FEE", w_one,
                "Up-Front Fee Request", "เรียกเก็บค่าธรรมเนียมล่วงหน้า (Up-Front Fee Request)",
                "Asks you to pay a fee before something is released to you. Scammers use a small fee to capture your card details.",
                patterns
            )
            continue
        add_finding(key, code, w_many if cues >= 2 else w_one, title_en, title_th, expl, patterns)

    storage_weight = storage_lure_weight(storage_cues(clean_full))
    if storage_weight:
        add_finding(
            "storage", "IND_STORAGE_RENEWAL_LURE", storage_weight,
            "Fake Cloud Storage or Renewal Notice" if storage_weight >= 35 else "Storage or Renewal Notice",
            "หลอกเรื่องพื้นที่คลาวด์ / ต่ออายุสมาชิก (Cloud Storage Scam)",
            "Says that your storage is full, a renewal failed or your photos will be deleted, and sends you to a payment page. "
            "Open your real storage account yourself to check; do not use the button in the message."
            if storage_weight >= 35 else
            "Mentions full storage, a failed renewal or files that will be deleted. Real services send such notices too, "
            "so check it in the service's own app.",
            strong=storage_weight >= 20
        )

    if re.search(NAMELESS_COPYRIGHT, clean_full):
        add_finding(
            "nameless", "IND_NAMELESS_COMPANY", 30,
            "No Real Company Name", "ไม่มีชื่อบริษัทจริง (No Real Company Name)",
            "The message is signed by a general word such as 'Cloud Storage' instead of a company. "
            "A real service tells you who it is.",
            [NAMELESS_COPYRIGHT]
        )
    if re.search(VAGUE_ORDER, clean_full):
        add_finding(
            "nameless", "IND_VAGUE_ORDER_DETAILS", 10,
            "Order Details Without Details", "รายละเอียดคำสั่งซื้อไม่ชัดเจน (Vague Order Details)",
            "It looks like an order confirmation, but where the date should be it says 'see account'. "
            "A company that really has your order knows the date.",
            [r"(?i)\bsee\s+(?:your\s+)?account\b"], strong=False
        )
    disguised = find_disguised_word(full_text or "")
    if disguised:
        add_finding(
            "disguise", "IND_DISGUISED_LETTERS", 25,
            "Letters Disguised to Slip Past Filters", "ใช้ตัวอักษรแปลงเพื่อหลบตัวกรอง (Disguised Letters)",
            f"The word '{disguised}' mixes ordinary letters with look-alike characters. People do not type like this; "
            "it is done so that spam filters cannot read the word.",
            [re.escape(plain_letters(disguised))]
        )

    for finding in check_sender(clean_full):
        line = next((s for s in sentence_classifications if finding["evidence"] in s["sentence"]), None)
        add_finding(
            finding["key"], finding["code"], finding["weight"], finding["title"], finding["title_th"],
            finding["explanation"], strong=finding["is_strong"]
        )
        findings[-1].update(box=line.get("box") if line else None, quote=line["sentence"] if line else None)

    if invoice_trap:
        add_finding(
            "invoice", "IND_INVOICE_PHONE_TRAP", 55,
            "Fake Invoice / Subscription Extortion", "หลอกแจ้งหนี้ / สินเชื่อปลอม (Fake Invoice & Loan Scheme)",
            "Contains fake renewal/billing claims combined with pressure to call or cancel"
            + (f" ({phone_numbers[0]})" if phone_numbers else "")
            + ". Scammers use this to get you to call fake call centers.",
            INVOICE_FINANCIAL_PATTERNS
        )
    elif any(not _CANCEL_ONLY.fullmatch(hit.strip()) for hit in invoice_hits):
        add_finding(
            "invoice", "IND_BILLING_MENTION", 10,
            "Unverified Billing Mention", "ข้อความเกี่ยวกับการเงิน (Financial Notification)",
            "Mentions an invoice, receipt or subscription. Normal for real purchases; verify in your account if you do not recognise it.",
            INVOICE_FINANCIAL_PATTERNS, strong=False
        )

    if callback_requested and not invoice_trap:
        add_finding(
            "vishing", "IND_CALLBACK_NUMBER", 15,
            "Customer Support Phone Trap (Vishing)", "หลอกให้โทรกลับ (Customer Support Vishing Trap)",
            "Asks you to call a phone number given in the message. Always look up the official number yourself.",
            VISHING_PHONE_PATTERNS, strong=False
        )

    has_action_channel = has_link or bool(phone_numbers) or bool(cta_hits)
    if cta_hits and (has_link or re.search(r"แอดไลน์|@line|lin\.ee|ทักไลน์|เพิ่มเพื่อน|\badd\s+(?:\w+\s+){0,2}(?:line|whatsapp|telegram|wechat)\b", low_full)):
        add_finding(
            "cta", "IND_LINK_CALL_TO_ACTION", 10,
            "Pushes You to a Link or Chat Contact", "ลิงก์อันตราย / แอดไลน์ปลอม (Phishing Link / LINE Trap)",
            "Urges you to tap a link, scan a code or add a chat contact to continue.",
            CTA_PATTERNS, strong=False
        )

    strong_keys = {f["key"] for f in findings if f["is_strong"]}
    request_keys = strong_keys & {"credential", "delivery", "payment", "invoice", "gov", "copyright", "otp", "loan", "fee", "prize", "storage", "virus"}
    if "urgency" in strong_keys and request_keys and has_action_channel:
        findings.append({
            "key": "compound", "code": "IND_COMPOUND_PRESSURE", "weight": 15,
            "title": "Pressure + Request + Contact Channel",
            "category": "รูปแบบหลอกลวงครบองค์ประกอบ (Compound Social Engineering)" if is_thai else "Compound Social Engineering",
            "explanation": "The message combines a deadline or threat, a request for money or details, and a link or phone number to act on. This three-part pattern is the signature of phishing.",
            "quote": None, "box": None, "is_strong": True
        })

    text_phishing_score = min(100, sum(f["weight"] for f in findings))

    # Determine Dominant Scam Archetype
    keys = {f["key"]: f for f in findings}
    if gov_threat:
        primary_category = "แอบอ้างเจ้าหน้าที่รัฐ / ตำรวจ (Authority Extortion)" if is_thai else "Government / Police Extortion Threat"
    elif "extortion" in keys and keys["extortion"]["weight"] >= 60:
        primary_category = "ข่มขู่แบล็กเมล (Blackmail / Extortion)" if is_thai else "Blackmail / Extortion Scam"
    elif "family" in keys:
        primary_category = "แอบอ้างคนในครอบครัว (Family Impersonation Scam)" if is_thai else "Family Impersonation ('Hi Mum' Scam)"
    elif "otp" in keys:
        primary_category = "หลอกขอรหัส OTP (OTP / Code Theft)" if is_thai else "OTP / Code Theft Scam"
    elif "gift" in keys:
        primary_category = "หลอกให้ซื้อบัตรของขวัญ (Gift Card Scam)" if is_thai else "Gift Card Impersonation Scam"
    elif "remote" in keys:
        primary_category = "หลอกติดตั้งแอปควบคุมเครื่อง (Remote Access Scam)" if is_thai else "Remote Access / Malicious App Scam"
    elif "virus" in keys:
        primary_category = "แจ้งเตือนไวรัสปลอม (Fake Virus Alert)" if is_thai else "Fake Invoice / Tech Support Scam"
    elif invoice_trap:
        primary_category = "หลอกแจ้งหนี้ / สินเชื่อปลอม (Fake Invoice & Loan Scam)" if is_thai else "Fake Invoice / Tech Support Scam"
    elif "loan" in keys:
        primary_category = "หลอกแจ้งหนี้ / สินเชื่อปลอม (Fake Invoice & Loan Scam)" if is_thai else "Loan / Refund Scam"
    elif "delivery" in keys:
        primary_category = "หลอกพัสดุตกค้าง (Delivery Smishing)" if is_thai else "Delivery / Postal Phishing"
    elif storage_weight >= 35:
        primary_category = "หลอกเรื่องพื้นที่คลาวด์ / ต่ออายุสมาชิก (Cloud Storage Scam)" if is_thai else "Fake Cloud Storage / Renewal Notice"
    elif "credential" in keys:
        primary_category = "หลอกขโมยรหัสผ่านและข้อมูลส่วนบุคคล (Credential Harvesting)" if is_thai else "Account Verification Phishing"
    elif "fee" in keys:
        primary_category = "เรียกเก็บค่าธรรมเนียมล่วงหน้า (Advance-Fee Scam)" if is_thai else "Advance-Fee Scam"
    elif "copyright" in keys:
        primary_category = "ข่มขู่ปิดบัญชี (Account Deletion Extortion)" if is_thai else "Account Deletion / Social Media Scam"
    elif "prize" in keys:
        primary_category = "หลอกแจกรางวัล / แต้มสะสม (Prize & Reward Scam)" if is_thai else "Prize / Lottery Scam"
    elif "job" in keys:
        primary_category = "งานออนไลน์หลอกลวง (Employment / Task Scam)" if is_thai else "Employment / Investment Scam"
    elif "payment" in keys:
        primary_category = "เร่งรัดให้ชำระเงิน (Payment Demand)" if is_thai else "Payment Demand Scam"
    elif "storage" in strong_keys:
        primary_category = "หลอกเรื่องพื้นที่คลาวด์ / ต่ออายุสมาชิก (Cloud Storage Scam)" if is_thai else "Fake Cloud Storage / Renewal Notice"
    elif strong_keys & {"nameless", "disguise"}:
        primary_category = "ข้อความไม่ระบุตัวตนผู้ส่ง (Sender Hides Who It Is)" if is_thai else "Sender Hides Who It Is"
    elif "sender" in strong_keys:
        primary_category = "ผู้ส่งอีเมลปลอม (Fake E-mail Sender)" if is_thai else "Fake E-mail Sender"
    elif "urgency" in keys:
        primary_category = "ข่มขู่และเร่งรัด (Urgent Account Pressure)" if is_thai else "Urgent Account Takeover"
    elif text_phishing_score >= 35:
        primary_category = "ข้อความน่าสงสัย (Suspicious Communication)" if is_thai else "Suspicious Communication"
    else:
        primary_category = "ข้อความทั่วไป / ความเสี่ยงต่ำ (General / Low Risk)" if is_thai else "General / Low Risk"

    return {
        "text_phishing_score": text_phishing_score,
        "is_phishing_text": text_phishing_score >= 35,
        "primary_category": primary_category,
        "detected_languages": detected_langs,
        "is_language_supported": lang_info["is_language_supported"],
        "unsupported_languages": lang_info["unsupported_languages"],
        "language_warning": lang_info["language_warning"],
        "detected_threat_types": detected_threats,
        "category_findings": findings,
        "sentence_classifications": sentence_classifications,
        "phishing_sentences_count": len(phishing_sentences),
        "highlight_boxes": highlight_boxes,
        "extracted_phones": phone_numbers,
        "extracted_emails": emails_found,
        "extracted_amounts": amounts_found,
        # Backward-compatible flags & lists
        "has_urgency": len(urgency_hits) > 0,
        "urgency_phrases": urgency_hits,
        "has_fear": len(urgency_hits) > 0 or len(copyright_hits) > 0 or gov_threat or len(extortion_hits) > 0,
        "fear_phrases": urgency_hits + copyright_hits + gov_hits + extortion_hits,
        "has_reward": len(prize_hits) > 0,
        "reward_phrases": prize_hits,
        "has_credential_request": len(cred_hits) > 0 or len(otp_hits) > 0,
        "credential_phrases": cred_hits + otp_hits,
        "has_financial_request": len(invoice_hits) > 0 or len(amounts_found) > 0 or len(payment_hits) > 0,
        "financial_phrases": invoice_hits + payment_hits,
        "has_delivery": len(delivery_hits) > 0,
        "has_family_impersonation": len(family_hits) > 0,
        "has_job_task_scam": len(job_hits) > 0,
        "has_gov_extortion": gov_threat,
        "has_otp_request": len(otp_hits) > 0,
        "has_gift_card_request": len(gift_hits) > 0 and "gift" in keys,
        "has_extortion": len(extortion_hits) > 0,
        "has_remote_access_request": len(remote_hits) > 0,
        "has_loan_lure": len(loan_hits) > 0,
        "has_callback_request": callback_requested
    }
