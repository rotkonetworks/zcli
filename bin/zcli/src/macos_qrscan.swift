// macOS webcam QR scanner helper for zcli.
//
// Built by build.rs with the system swiftc and embedded into the zcli binary;
// zcli extracts it to the user cache on first use. Uses AVFoundation for
// capture and Vision for QR decoding, so there is nothing to install.
//
// usage: zcli-qrscan [camera-index] [timeout-secs]
// stdout: the decoded QR payload bytes
// exit:   0 decoded, 2 no QR before timeout, 3 camera access denied,
//         4 camera unavailable

import AVFoundation
import Foundation
import Vision

let args = CommandLine.arguments
let wantIndex = args.count > 1 ? Int(args[1]) : nil
let timeout = args.count > 2 ? (Double(args[2]) ?? 60) : 60

func fail(_ msg: String, _ code: Int32) -> Never {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
    exit(code)
}

// Never block forever on a permission prompt nobody can answer (e.g. ssh).
switch AVCaptureDevice.authorizationStatus(for: .video) {
case .authorized:
    break
case .notDetermined:
    let sem = DispatchSemaphore(value: 0)
    var granted = false
    AVCaptureDevice.requestAccess(for: .video) { ok in
        granted = ok
        sem.signal()
    }
    if sem.wait(timeout: .now() + 60) == .timedOut {
        fail("camera permission prompt not answered", 3)
    }
    if !granted { fail("camera access denied", 3) }
case .denied, .restricted:
    fail("camera access denied; allow it in System Settings > Privacy & Security > Camera", 3)
@unknown default:
    fail("camera access unavailable", 3)
}

var types: [AVCaptureDevice.DeviceType] = [.builtInWideAngleCamera, .continuityCamera]
if #available(macOS 14.0, *) {
    types.append(.external)
} else {
    types.append(.externalUnknown)
}
let devices = AVCaptureDevice.DiscoverySession(
    deviceTypes: types, mediaType: .video, position: .unspecified
).devices
if devices.isEmpty { fail("no camera found", 4) }
let device: AVCaptureDevice
if let i = wantIndex {
    guard i < devices.count else {
        fail("camera index \(i) not found (\(devices.count) available)", 4)
    }
    device = devices[i]
} else {
    device = AVCaptureDevice.default(for: .video) ?? devices[0]
}

final class Grabber: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
    var done = false

    func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        if done { return }
        guard let pixels = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try? VNImageRequestHandler(cvPixelBuffer: pixels, options: [:]).perform([request])
        for observation in request.results ?? [] {
            // payloadStringValue is the decoded text; payloadData is the raw
            // QR segment data (mode header + padding), not the payload.
            guard let text = observation.payloadStringValue else { continue }
            done = true
            FileHandle.standardOutput.write(text.data(using: .utf8) ?? Data())
            exit(0)
        }
    }
}

let session = AVCaptureSession()
session.sessionPreset = .high
guard let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) else {
    fail("cannot open camera \(device.localizedName)", 4)
}
session.addInput(input)
let output = AVCaptureVideoDataOutput()
output.alwaysDiscardsLateVideoFrames = true
let grabber = Grabber()
output.setSampleBufferDelegate(grabber, queue: DispatchQueue(label: "zcli.qrscan"))
guard session.canAddOutput(output) else { fail("cannot read camera frames", 4) }
session.addOutput(output)
session.startRunning()
DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
    fail("no QR detected", 2)
}
RunLoop.main.run()
