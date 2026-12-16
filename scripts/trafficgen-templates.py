#!/usr/bin/env python3
"""Builds cmd/trafficgen/templates.json from a recorded browser session (D43).

Usage (repo root): python3 scripts/trafficgen-templates.py cmd/trafficgen/templates.json
Reads data/lab/recordings/2026-12-16-browser.jsonl (gitignored). The step boundaries (row
numbers) and the request bodies (from the Juice Shop v20.5.0 frontend code) are specific to that
recording and version: a new Juice Shop version means a new recording and new boundaries."""
import json, sys
rec = [json.loads(l) for l in open("data/lab/recordings/2026-12-16-browser.jsonl")]
G = lambda p: {"method": "GET", "path": p}
paths = [r["RequestPath"] for r in rec]
images = sorted({p.rsplit("/", 1)[1] for p in paths if p.startswith("/assets/public/images/products/") and p.endswith("-1x.avif")})
home_images = [G(p) for p in paths[30:51]]                      # the product list's images, in recorded order
config = G("/rest/admin/application-configuration")
favicon = G("/assets/public/favicon_js.ico")
sock = "/socket.io/?EIO=4&transport=polling&t={rand}"
steps = {
  "app_load": [G(p) for p in paths[0:9]]
    + [{"method": "GET", "path": sock, "save": {"sid": "sid"}}, G("/assets/i18n/en.json"),
       G("/rest/admin/application-version"), config, G("/api/Challenges/?name=Score%20Board"), G("/rest/languages"),
       G("/rest/admin/application-version"), config, G("/api/Quantitys/"), G("/rest/products/search?q="),
       G("/assets/public/images/JuiceShop_Logo.png"), config, G("/media/material-icons-LEZCGFVT.woff2"),
       {"method": "POST", "path": sock + "&sid={sid}", "body": "40", "content_type": "text/plain;charset=UTF-8"},
       G(sock + "&sid={sid}"), config, config, config, favicon, G("/api/Challenges/?name=Score%20Board")]
    + home_images,
  "home": [G("/api/Quantitys/"), G("/rest/products/search?q="), favicon] + home_images,
  "search": [G("/api/Quantitys/"), G("/rest/products/search?q="), favicon, G("/assets/public/images/products/{image}")],
  "product": [G("/rest/products/{product}/reviews"), G("/rest/user/whoami?fields=email"), G("/api/Products/{product}?d={date}")],
  "recycle": [G(p) for p in paths[68:77]],
  "chatbot": [G(p) for p in paths[101:104]],
  "photo_wall": [G(p) for p in paths[104:118]],
  "about": [G(p) for p in paths[118:124]],
  "register": [config, favicon,
    {"method": "GET", "path": "/api/SecurityQuestions/", "save": {"security_question": "data.0"}},
    {"method": "POST", "path": "/api/Users/", "save": {"user_id": "data.id"},
     "body": '{"email":{email},"password":{password},"passwordRepeat":{password},"securityQuestion":{security_question},"securityAnswer":{answer}}'},
    {"method": "POST", "path": "/api/SecurityAnswers/",
     "body": '{"UserId":{user_id},"answer":{answer},"SecurityQuestionId":{security_question.id}}'},
    config, favicon],
  "login": [G("/rest/user/whoami?fields=email"), G("/rest/user/whoami"),
    {"method": "POST", "path": "/rest/user/login", "body": '{"email":{email},"password":{password}}',
     "save": {"token": "authentication.token", "bid": "authentication.bid"}},
    G("/rest/basket/{bid}"), G("/rest/basket/{bid}"), G("/rest/user/whoami?fields=email"), G("/rest/user/whoami")],
  "basket": [{"method": "POST", "path": "/api/BasketItems/", "body": '{"ProductId":{product},"BasketId":{bid},"quantity":1}'},
    G("/rest/basket/{bid}"), G("/rest/user/whoami?fields=email"), favicon, G("/assets/public/images/products/{image}")],
  "feedback": [G("/rest/user/whoami?fields=id,email"),
    {"method": "GET", "path": "/rest/captcha/", "save": {"captcha_id": "captchaId", "captcha_answer": "answer"}}, favicon,
    {"method": "POST", "path": "/api/Feedbacks/",
     "body": '{"UserId":{user_id},"captchaId":{captcha_id},"captcha":{captcha_answer},"comment":{comment},"rating":{rating}}'},
    G("/rest/user/whoami?fields=id,email"), {"method": "GET", "path": "/rest/captcha/"}],
  "change_password": [G("/rest/user/change-password?current={password}&new={password}&repeat={password}")],
  "api_search": [G("/rest/products/search?q={query}")],
}
t = {
  "app": "OWASP Juice Shop v20.5.0",
  "source": "Recorded from a real browser session (data/lab/recordings/2026-12-16-browser.jsonl, D43); bodies from the v20.5.0 frontend code.",
  "rules": [
    "{name} is replaced by a value: in a path URL-encoded like JavaScript's encodeURIComponent, in a body as JSON (strings quoted, objects as JSON).",
    "{rand} is 8 fresh random characters and {date} is today in JavaScript's toDateString form, new for every request.",
    "user_values are picked once per user; step_values are picked again at the start of every step.",
    "save copies values out of the JSON response (the first '{' onward) by dotted path; a.0.b indexes into lists.",
    "{a.b} reads inside a saved value with the same dotted path rule.",
    "Saving token logs the user in: from then on every request carries 'Authorization: Bearer <token>' and the 'token' cookie, as the frontend does.",
    "Steps listed in once run only the first time a user reaches them."
  ],
  "user_values": {
    "password": ["Lab-Passw0rd!", "O'Neil-Пароль 2", "Kiwi&Lime=42", "my pass phrase 2026", "Ünïcödé#Saft1", "correct horse battery"],
    "answer": ["Pumpkin", "Smith-Jones", "O'Brien", "Мария", "Fluffy the 2nd", "Zürich"]
  },
  "step_values": {
    "product": [1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 29, 30, 32, 33, 34, 35, 36, 37, 38, 41, 42, 43, 45, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56],  # ids from /rest/products/search?q= on v20.5.0
    "image": images,
    "rating": [1, 2, 3, 4, 5],
    "comment": ["Lovely juice", "Delivery took a while, but O'Neil at support was great!", "Сок отличный, спасибо", "5/5 would buy again",
                "Too sweet for me :(", "Prices are 10% higher than last month?", "Great \"Permafrost\" edition", "Kids' favourite - the banana one"],
    "query": ["apple", "O'Neil", "lemon-lime", "сок", "Äpfel", "orange juice 1l", "banana & kiwi", "100% juice", "kids' smoothie",
              "melon bike", "\"best\" juice", "café au lait", "fan girlie", "eggfruit", "green smoothie 0.5l"]
  },
  "steps": steps,
  "once": ["register"],
  "journeys": [
    {"name": "browse", "weight": 35, "steps": ["app_load", "product", "home", "search", "product", "product"]},
    {"name": "explore", "weight": 15, "steps": ["app_load", "about", "photo_wall", "recycle", "chatbot", "home"]},
    {"name": "shopper", "weight": 20, "steps": ["app_load", "product", "register", "login", "basket", "search", "basket"]},
    {"name": "feedback", "weight": 10, "steps": ["app_load", "register", "login", "feedback"]},
    {"name": "account", "weight": 5, "steps": ["app_load", "register", "login", "change_password", "home"]},
    {"name": "api_client", "weight": 15, "steps": ["api_search", "api_search", "api_search"]}
  ]
}
json.dump(t, open(sys.argv[1], "w"), ensure_ascii=False, indent=1)
print("steps:", {k: len(v) for k, v in steps.items()}, "images:", len(images))
