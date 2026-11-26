import Foundation
enum SecureSessionError: Error { case invalidInvite, cannotSendYet, authenticationFailed, corruptState, internalError(Int32) }
protocol SecureSession: AnyObject {
    var isInitiator: Bool { get }          // true = joined via invite (Alice), false = created invite (Bob)
    var canSend: Bool { get }              // Bob can't send until he has received Alice's first message
    var sendAddress: Data { get }          // 32 bytes, current PBB write address
    var recvAddress: Data { get }          // 32 bytes, current PBB read address
    func encrypt(_ plaintext: Data) throws -> (header: Data, ciphertext: Data, address: Data, nextAddress: Data)
    func commitSend(nextAddress: Data) throws          // call only after the POST succeeded
    func decrypt(header: Data, ciphertext: Data) throws -> Data   // reads at recvAddress, advances it on success
    func serialize() throws -> Data
}
protocol SecureSessionFactory {
    func createInvite() throws -> (invite: Data, session: SecureSession)   // invite is 129 bytes
    func acceptInvite(_ invite: Data) throws -> SecureSession
    func restore(_ blob: Data) throws -> SecureSession
}
