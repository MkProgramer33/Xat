import os

from protocol import DoubleRatchet, generate_dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from user import User


def main():
    print("Message exchange between two users in the Public Bulletin Board (PBB) protocol.")


    Bob = User("Bob", password="BobPassword")
    Alice = User("Alice", password="AlicePassword")

    print("First, Alice and Bob meet in a cafe and exchange their public keys, stablish an initial Root key, and their Header encription keys.")

    AsymetricAlice = generate_dh()
    AsymetricBob = generate_dh()
    SK = os.urandom(32)

    shared_hkAlice = os.urandom(32)
    shared_nhkBob = os.urandom(32)

    '''
        Alice takes Bob's public key, the shared keys and proceeds to initialize the PBB protocol.

        Alice has:

        - Her own private key
        - Bob's public key
        - Shared Header Key
        - Shared Non-Header Key

        Alice generates:

        - K_addr: Used to calculate the necessary addreses for the PBB protocol

    '''

    K_addr = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'PBB Protocol Address Key',
    ).derive(SK)

    #Address where Alice will write and Bob will read the message

    addressAtoB_Alice = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'PBB Protocol Address A to B',
    ).derive(K_addr)

    #Address where Bob will write and Alice will read the message

    addressBtoA_Alice = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'PBB Protocol Address B to A',
    ).derive(K_addr)

    # Then Alice initializes her Double Ratchet instance with the shared keys and their own private keys.

    AliceRatchet = DoubleRatchet.init_alice(
            SK, AsymetricBob.public_key(), shared_hkAlice, shared_nhkBob,
            header_encryption=True)

    '''
        Bob takes Alices's public key, the shared keys and proceeds to initialize the PBB protocol.

        Bob has:

        - His own private key
        - Alice's public key
        - Shared Header Key
        - Shared Non-Header Key

        Bob generates:

        - K_addr: Used to calculate the necessary addreses for the PBB protocol

    '''

    K_addr = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'PBB Protocol Address Key',
    ).derive(SK)

    #Address where Alice will write and Bob will read the message

    addressAtoB_Bob = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'PBB Protocol Address A to B',
    ).derive(K_addr)

    #Address where Bob will write and Alice will read the message

    addressBtoA_Bob = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'PBB Protocol Address B to A',
    ).derive(K_addr)

    # Then Bob initializes his Double Ratchet instance with the shared keys and their own private keys.

    BobRatchet = DoubleRatchet.init_bob(
            SK, AsymetricBob, shared_hkAlice, shared_nhkBob, header_encryption=True)

    # ----------------------

    assert addressAtoB_Alice == addressAtoB_Bob, "Addresses A to B do not match!"
    assert addressBtoA_Alice == addressBtoA_Bob, "Addresses B to A do not match!"


    '''
    Alice sends a message to Bob, encrypting it with her Double Ratchet instance 
    and writing it to the PBB at the address that is the generation of the encription of the address and the key used to encrypt the message.
    This way a new address is generated each message.
    '''

    write_address = addressAtoB_Alice                      # where THIS msg goes
    h, c, addressAtoB_Alice = AliceRatchet.encrypt(b"Hello Bob...", write_address)
    pbb_note = {"address": write_address, "payload": {"header": h, "ciphertext": c}}

    ''' 
    Alice writes the message to the PBB at the address where Bob will read it. In a way that:

    - PBB note = 
    {
        "address": wrtite_address,
        "payload": {
            "header": h,
            "ciphertext": c
        }
    }
    '''

    pbb_note = {
        "address": write_address,
        "payload": {
            "header": h,
            "ciphertext": c
        }
    }

    '''
    Bob reads the message from the PBB at the address where Alice wrote it, and decrypts it with his Double Ratchet instance.
    '''

    print(f"Bob reads the message from the PBB at address: {pbb_note['address']}")
    # Bob reads at the pre-shared bootstrap address — no recomputation needed
    read_address = addressAtoB_Bob
    assert pbb_note["address"] == read_address
    m, addressAtoB_Bob = BobRatchet.decrypt(h, c, read_address)
    print(f"Decrypted: {m}, next A->B address: {addressAtoB_Bob.hex()}")


    print(f"Decrypted message: {m}")


    '''
    Alice second message to Bob, encrypting it with her Double Ratchet instance
    '''
    write_address = addressAtoB_Alice                      # where THIS msg goes
    h, c, addressAtoB_Alice = AliceRatchet.encrypt(b"This is my second message to Bob!s", write_address)
    pbb_note = {"address": write_address, "payload": {"header": h, "ciphertext": c}}


    '''
    Bob reads second messagee.
    '''
    
    print(f"Bob reads the message from the PBB at address: {pbb_note['address']}")
    # Bob reads at the pre-shared bootstrap address — no recomputation needed
    read_address = addressAtoB_Bob
    assert pbb_note["address"] == read_address
    m, addressAtoB_Bob = BobRatchet.decrypt(h, c, read_address)
    print(f"Decrypted: {m}, next A->B address: {addressAtoB_Bob.hex()}")


    print(f"Decrypted message: {m}")

# __name__
if __name__=="__main__":
    main()