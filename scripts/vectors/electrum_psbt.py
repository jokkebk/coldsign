"""Electrum side of the PSBT exchange. Offline; uses only public keys.

create:   builds a PSBT the way an Electrum watch-only wallet does.
finalize: reads the signed PSBT, lets Electrum verify and finalize it.
"""
import json, sys
from electrum_ecc import ECPubkey, ecdsa_sig64_from_der_sig
from electrum.bip32 import BIP32Node
from electrum.bitcoin import address_to_script, pubkey_to_address
from electrum.crypto import sha256d
from electrum.descriptor import get_singlesig_descriptor_from_legacy_leaf
from electrum.transaction import (PartialTransaction, PartialTxInput, PartialTxOutput,
                                  Transaction, TxInput, TxOutpoint, TxOutput, tx_from_any)

job = json.load(sys.stdin)
if job['action'] == 'create':
    node = BIP32Node.from_xkey(job['zpub'])
    root = bytes.fromhex(job['fingerprint'])
    def key(chain, index):
        return node.subkey_at_public_derivation([chain, index]).eckey.get_public_key_bytes()
    H = 0x80000000
    inputs = []
    for n, (chain, index, value) in enumerate(job['coins']):
        address = pubkey_to_address('p2wpkh', key(chain, index).hex())
        funding_in = TxInput(prevout=TxOutpoint(txid=bytes([n + 1]) * 32, out_idx=0),
                             script_sig=b'', nsequence=0xfffffffd, witness=bytes.fromhex('0101ff'))
        funding = Transaction(None)
        funding._inputs = [funding_in]
        funding._outputs = [TxOutput.from_address_and_value(address, value)]
        funding._locktime, funding._version = 0, 2
        funding = Transaction(funding.serialize())
        txin = PartialTxInput(prevout=TxOutpoint(bytes.fromhex(funding.txid()), 0), nsequence=0xfffffffd)
        txin.utxo = funding
        txin.witness_utxo = funding.outputs()[0]
        txin.script_descriptor = get_singlesig_descriptor_from_legacy_leaf(
            pubkey=key(chain, index).hex(), script_type='p2wpkh')
        txin.bip32_paths[key(chain, index)] = (root, [84 + H, H, H, chain, index])
        inputs.append(txin)
    change = pubkey_to_address('p2wpkh', key(1, 5).hex())
    outputs = [PartialTxOutput.from_address_and_value(job['to'], job['amount']),
               PartialTxOutput.from_address_and_value(change, job['change'])]
    outputs[1].bip32_paths[key(1, 5)] = (root, [84 + H, H, H, 1, 5])
    tx = PartialTransaction.from_io(inputs, outputs, locktime=980000, version=2)
    print(json.dumps({'psbt': tx._serialize_as_base64(), 'txid': tx.txid(), 'fee': tx.get_fee()}))
else:
    tx = tx_from_any(job['psbt'])
    valid = []
    for n, txin in enumerate(tx.inputs()):
        (pubkey, sig), = txin.sigs_ecdsa.items()
        # A wallet adds the descriptor itself when it recognises the address.
        txin.script_descriptor = get_singlesig_descriptor_from_legacy_leaf(
            pubkey=pubkey.hex(), script_type='p2wpkh')
        digest = sha256d(tx.serialize_preimage(n))
        valid.append(sig[-1] == 1 and ECPubkey(pubkey).ecdsa_verify(
            ecdsa_sig64_from_der_sig(sig[:-1]), digest))
    complete = tx.is_complete()
    tx.finalize_psbt()
    print(json.dumps({'valid': all(valid), 'complete': complete, 'txid': tx.txid(),
                      'finalTx': tx.serialize_to_network()}))
