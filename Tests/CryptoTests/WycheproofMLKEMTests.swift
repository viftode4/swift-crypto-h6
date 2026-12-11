import Crypto
import Foundation
import XCTest
@testable import Crypto

private func hx(_ s: String) -> Data {
    var d = Data(); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); d.append(UInt8(s[i..<j], radix: 16)!); i = j }
    return d
}
private func load(_ name: String) throws -> [[String: Any]] {
    let dir = ProcessInfo.processInfo.environment["WYCHEPROOF"]!
    let o = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: "\(dir)/\(name).json"))) as! [String: Any]
    return (o["testGroups"] as! [[String: Any]]).flatMap { $0["tests"] as! [[String: Any]] }
}
private func bytes(_ s: SymmetricKey) -> Data { s.withUnsafeBytes { Data($0) } }

final class WycheproofMLKEMTests: XCTestCase {
    func run768(_ f: String, _ kind: String) throws {
        var fails = 0, n = 0
        for t in try load(f) {
            n += 1
            let id = t["tcId"] as! Int, res = t["result"] as! String
            func bad(_ m: String) { fails += 1; print("MISMATCH \(f) tc\(id) [\(t["comment"] ?? "")] flags=\(t["flags"] ?? []) result=\(res): \(m)") }
            do {
                switch kind {
                case "keygen":
                    let k = try MLKEM768.PrivateKey(seedRepresentation: hx(t["seed"] as! String), publicKey: nil)
                    if k.publicKey.rawRepresentation != hx(t["ek"] as! String) { bad("ek differs") }
                case "full":
                    let k = try MLKEM768.PrivateKey(seedRepresentation: hx(t["seed"] as! String), publicKey: nil)
                    if k.publicKey.rawRepresentation != hx(t["ek"] as! String) { bad("ek differs") }
                    let K = try k.decapsulate(hx(t["c"] as! String))
                    if res == "invalid" { bad("decaps accepted") } else if bytes(K) != hx(t["K"] as! String) { bad("K differs") }
                case "encaps":
                    let pk = try MLKEM768.PublicKey(rawRepresentation: hx(t["ek"] as! String))
                    let r = try pk.encapsulateWithSeed(encapSeed: hx(t["m"] as! String))
                    if res == "invalid" { bad("encaps accepted") }
                    else if r.encapsulated != hx(t["c"] as! String) || bytes(r.sharedSecret) != hx(t["K"] as! String) { bad("c/K differ") }
                default: break
                }
            } catch {
                if res != "invalid" { bad("threw \(error)") }
            }
        }
        print("DONE \(f): \(n) tests, \(fails) mismatches")
        XCTAssertEqual(fails, 0)
    }
    func testKeygen() throws { try run768("mlkem_768_keygen_seed_test", "keygen") }
    func testFull() throws { try run768("mlkem_768_test", "full") }
    func testEncaps() throws { try run768("mlkem_768_encaps_test", "encaps") }
}
