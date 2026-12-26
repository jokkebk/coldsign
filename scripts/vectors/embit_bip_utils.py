import json,sys,unicodedata
from embit import bip39, bip32, script
from embit.networks import NETWORKS
from bip_utils import Bip39SeedGenerator, Bip84, Bip84Coins, Bip44Changes
cases=json.load(open(sys.argv[1])); out=[]
for c in cases:
    if c['kind']!='bip39': continue
    seed=bip39.mnemonic_to_seed(c['mnemonic'],unicodedata.normalize('NFKD',c['passphrase']))
    root=bip32.HDKey.from_seed(seed); acc=root.derive("m/84h/0h/0h")
    zpub=acc.to_public().to_base58(version=NETWORKS['main']['zpub'])
    a=[[script.p2wpkh(acc.derive([ch,i])).address(NETWORKS['main']) for i in c['indexes']] for ch in (0,1)]
    b=Bip84.FromSeed(Bip39SeedGenerator(c['mnemonic']).Generate(c['passphrase']),Bip84Coins.BITCOIN).Purpose().Coin().Account(0)
    b2=[[b.Change(ch).AddressIndex(i).PublicKey().ToAddress() for i in c['indexes']] for ch in (Bip44Changes.CHAIN_EXT,Bip44Changes.CHAIN_INT)]
    assert a==b2 and b.PublicKey().ToExtended()==zpub
    out.append({**c,'account':'bip84','fingerprint':root.child(0).fingerprint.hex(),'xpub':zpub,'receiving':a[0],'change':a[1]})
json.dump(out,sys.stdout,indent=1)
