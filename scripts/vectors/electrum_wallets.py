import json,sys
from electrum import mnemonic,keystore,bitcoin,constants
from electrum.simple_config import SimpleConfig
cases=json.load(sys.stdin); out=[]
for c in cases:
    if c['kind']=='bip39': continue
    t=mnemonic.calc_seed_type(c['mnemonic'])
    ks=keystore.from_seed(c['mnemonic'],passphrase=c['passphrase'],for_multisig=False)
    typ='p2wpkh' if t=='segwit' else 'p2pkh'
    f=lambda ch:[bitcoin.pubkey_to_address(typ,ks.derive_pubkey(ch,i).hex()) for i in c['indexes']]
    out.append({**c,'kind':'electrum-'+t,'account':'electrum-segwit' if t=='segwit' else 'electrum-legacy','fingerprint':ks.get_root_fingerprint(),'xpub':ks.get_master_public_key(),'receiving':f(0),'change':f(1)})
json.dump(out,sys.stdout,indent=1)
