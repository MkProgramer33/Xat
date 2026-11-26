import os

from protocol import DoubleRatchet, generate_dh

def main():
    print("Message exchange between two users with Signal protocol.")


    #Bob = User("Bob")
    #Alice = User("Alice")

    print("First, Alice and Bob meet in a cafe and exchange their public keys, stablish an initial Root key, and their Header encription keys.")

    AsymetricAlice = generate_dh()
    AsymetricBob = generate_dh()
    SK = os.urandom(32)

    shared_hkAlice = os.urandom(32)
    shared_nhkBob = os.urandom(32)

    print("Then Alice and Bob initialize their Double Ratchet instances with the shared keys and their own private keys.")

    BobRatchet = DoubleRatchet.init_bob(
            SK, AsymetricBob, shared_hkAlice, shared_nhkBob, header_encryption=True)
            
    AliceRatchet = DoubleRatchet.init_alice(
            SK, AsymetricBob.public_key(), shared_hkAlice, shared_nhkBob,
            header_encryption=True)

    h, c = AliceRatchet.encrypt(b"Hello Bob, this is Alice!")

    m = BobRatchet.decrypt(h, c)

    print(f"Decrypted message: {m}")

# __name__
if __name__=="__main__":
    main()