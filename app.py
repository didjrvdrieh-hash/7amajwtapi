from flask import Flask, request, jsonify
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import urllib3
import json

urllib3.disable_warnings()

app = Flask(__name__)

KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

def encrypt_data(data_hex):
    data_bytes = bytes.fromhex(data_hex)
    cipher = AES.new(KEY, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(data_bytes, AES.block_size)).hex()

@app.route('/api/token', methods=['GET'])
def get_token():
    uid = request.args.get('uid')
    password = request.args.get('password')
    
    if not uid or not password:
        return jsonify({"error": "يجب تقديم uid و password"}), 400
    
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close"
    }
    
    data = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": "",
        "client_id": "100067"
    }
    
    try:
        r = requests.post(url, headers=headers, data=data, verify=False, timeout=10)
        if r.status_code != 200:
            return jsonify({"error": f"Server errorر: {r.status_code}"}), 500
        
        result = r.json()
        new_token = result.get('access_token', '')
        new_openid = result.get('open_id', '')
        
        if not new_token or not new_openid:
            return jsonify({"error": "Incomplete API data"}), 500
        
        old_token = "c69ae208fad72738b674b2847b50a3a1dfa25d1a19fae745fc76ac4a0e414c94"
        old_openid = "4306245793de86da425a52caadf21eed"
        
        template = bytes.fromhex('1a13323032352d31312d32362030313a35313a3238220966726565206669726528013a07312e3132302e314232416e64726f6964204f532039202f204150492d3238202850492f72656c2e636a772e32303232303531382e313134313333294a0848616e6468656c64520c4d544e2f537061636574656c5a045749464960800a68d00572033234307a2d7838362d3634205353453320535345342e3120535345342e32204156582041565832207c2032343030207c20348001e61e8a010f416472656e6f2028544d292036343092010d4f70656e474c20455320332e329a012b476f6f676c657c36323566373136662d393161372d343935622d396631362d303866653964336336353333a2010e3137362e32382e3133392e313835aa01026172b201203433303632343537393364653836646134323561353263616164663231656564ba010134c2010848616e6468656c64ca010d4f6e65506c7573204135303130ea014063363961653230386661643732373338623637346232383437623530613361316466613235643161313966616537343566633736616334613065343134633934f00101ca020c4d544e2f537061636574656cd2020457494649ca03203161633462383065636630343738613434323033626638666163363132306635e003b5ee02e8039a8002f003af13f80384078004a78f028804b5ee029004a78f029804b5ee02b00404c80401d2043d2f646174612f6170702f636f6d2e6474732e667265656669726574682d66705843537068495636644b43376a4c2d574f7952413d3d2f6c69622f61726de00401ea045f65363261623933353464386662356662303831646233333861636233333439317c2f646174612f6170702f636f6d2e6474732e667265656669726574682d66705843537068495636644b43376a4c2d574f7952413d3d2f626173652e61706bf00406f804018a050233329a050a32303139313139303236a80503b205094f70656e474c455332b805ff01c00504e005be7eea05093372645f7061727479f205704b717348543857393347646347335a6f7a454e6646775648746d377171316552554e6149444e67526f626f7a4942744c4f695943633459367a767670634943787a514632734f453463627974774c7334785a62526e70524d706d5752514b6d654f35766373386e51594268777148374bf805e7e4068806019006019a060134a2060134b2062213521146500e590349510e460900115843395f005b510f685b560a6107576d0f0366')
        
        modified = template.replace(old_openid.encode(), new_openid.encode())
        modified = modified.replace(old_token.encode(), new_token.encode())
        encrypted = encrypt_data(modified.hex())
        
        headers2 = {
            "Host": "clientbp.ggwhitehawk.comloginbp",
            'X-Unity-Version': '2018.4.11f1',
            'ReleaseVersion': 'OB52',
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-GA': 'v1 1',
            'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 7.1.2; ASUS_Z01QD Build/QKQ1.190825.002)',
            'Host': 'loginbp.ggwhitehawk.com',
            'Connection': 'Keep-Alive',
            'Accept-Encoding': 'gzip'
        }
        
        r2 = requests.post("https://loginbp.ggwhitehawk.com/MajorLogin", 
                          headers=headers2, 
                          data=bytes.fromhex(encrypted), 
                          verify=False, 
                          timeout=10)
        
        if r2.status_code == 200 and len(r2.text) > 10:
            text = r2.text
            start = text.find("eyJhbGciOiJIUzI1NiIsInN2ciI6IjEiLCJ0eXAiOiJKV1QifQ")
            if start != -1:
                token = text[start:]
                second_dot = token.find(".", token.find(".") + 1)
                jwt = token[:second_dot + 44]
                
                return jsonify({
                    "token": jwt,
                    "message": "The token was successfully obtained",
                    "by": "7ama"
                })
        
        return jsonify({"error": "Token extraction failed"}), 500
        
    except Exception as e:
        return jsonify({"error": f"mistake: {str(e)}"}), 500

@app.route('/', methods=['GET'])
def home():
    return jsonify({
        "message": "JWT Generator API",
        "usage": "GET /api/token?uid={uid}&password={password}",
        "author": "7ama"
    })

if __name__ == '__main__':
    app.run(debug=True)