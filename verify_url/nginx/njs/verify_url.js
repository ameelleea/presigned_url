import qs from "querystring";
import fs from 'fs';

var PATH = "/var/lib/nginx/keys/"

//Converts a string into an ArrayBuffer
function str2ab(str) { 
    const buf = new ArrayBuffer(str.length);
    const bufView = new Uint8Array(buf);
    for (let i = 0, strLen = str.length; i < strLen; i++) {
        bufView[i] = str.charCodeAt(i);
    }

    return buf;
}

//Takes a pem key from file and turns it into an ArrayBuffer
function pemToDer(pem) { 
    const pemHeader = "-----BEGIN PUBLIC KEY-----";
    const pemFooter = "-----END PUBLIC KEY-----";
    const pemContents = pem.substring(pemHeader.length, pem.length - pemFooter.length-1)
                            .replaceAll('\n', '');

    const binaryDer = str2ab(atob(pemContents));

    return binaryDer;
}

// Imports key from file and returns it as an ArrayBuffer
async function importDerKey(client_id) {
    console.log(`${PATH}${client_id}_public.pem`)
    const pemKey = fs.readFileSync(`${PATH}${client_id}_public.pem`, "utf8");

    return pemToDer(pemKey)
}


/*Validates signed url*/
async function verify_url(r){
    try{
        console.log("VERIFYING URL")

        //Parsing url
        let reqBody = JSON.parse(r.requestText);
        let url = reqBody.url;
        let bytes = reqBody.data ? Uint8Array.from(atob(reqBody.data), 
                                   c => c.charCodeAt(0)) : null;

        const urlcomponents = url.split('?');
        const cleanUrl = urlcomponents[0]
        const path = '/' + cleanUrl.split('//')[1].split('/').slice(1).join('/');


        const args = qs.parse(urlcomponents[1]);
        let query_string = urlcomponents[1].split('&X-signature')[0];

        //Dati necessari verifica firma
        const client_id = args['X-Client-ID']

        const derKey = await importDerKey(client_id);

        const public_key = await crypto.subtle.importKey('spki', 
                                                        derKey, 
                                                        {
                                                            name: args['X-Algorithm'], 
                                                            hash: args['X-Hash']
                                                        }, 
                                                        false, 
                                                        ['verify']);

        const signature = str2ab(atob(Buffer.from(args['X-signature'], 'base64url')
                          .toString('base64')));
        const payload = str2ab(`${path}${query_string}`);

        //Validazione firma
        const verified = await crypto.subtle.verify({
                                                        name: args['X-Algorithm'], 
                                                        saltLength: 222
                                                    }, 
                                                    public_key, 
                                                    signature, 
                                                    payload);

        if(!verified){
            r.return(403, "INVALID SIGNATURE\n");
            return;
        }else{
            console.log("SIGNATURE VALID");
        }

        //Validazione timestamp
        let expires = new Date(args['X-expires']);
        const now = new Date();
        let link_expired = new Date(args['X-expires']) < now;
        console.log(`CURRENT DATETIME: ${now}`);
        console.log(`EXPIRY DATETIME: ${expires}`);

        if (!link_expired) {
            console.log("URL VALID");
        }else{
            r.return(403, "URL EXPIRED\n");
            return;
        }

        console.log("All parameters valid, sending subrequest to storage...")
        const subreq = r.subrequest(`${path}`, {
            method: args['Method'],
            body: bytes,
            headers: {
                'Content-Type': 'text/plain'
            }
        });

        const resp = await subreq;
        r.return(resp.status, `${resp.responseText}\n`);
    }catch(e){
        console.log(e);
    }
}

export default {verify_url}