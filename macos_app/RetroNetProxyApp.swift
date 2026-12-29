/*
 * Retro Net Proxy — Native macOS SwiftUI Menu Bar App
 *
 * Copyright (c) 2026, Marco Ermini <marco.ermini.dr@ieee.org>
 * Licensed under the Apache License, Version 2.0.
 */

import AppKit
import Darwin
import SwiftUI

final class ProxyController: ObservableObject {
  @Published var bindAddress: String {
    didSet { UserDefaults.standard.set(bindAddress, forKey: "bindAddress") }
  }
  @Published var httpPortText: String {
    didSet { UserDefaults.standard.set(httpPortText, forKey: "httpPortText") }
  }
  @Published var cnpEnabled: Bool {
    didSet { UserDefaults.standard.set(cnpEnabled, forKey: "cnpEnabled") }
  }
  @Published var cnpPortText: String {
    didSet { UserDefaults.standard.set(cnpPortText, forKey: "cnpPortText") }
  }
  @Published var clientAllowCsv: String {
    didSet { UserDefaults.standard.set(clientAllowCsv, forKey: "clientAllowCsv") }
  }
  @Published var httpsUpgrade: Bool {
    didSet { UserDefaults.standard.set(httpsUpgrade, forKey: "httpsUpgrade") }
  }
  @Published var emulateTags: Bool {
    didSet { UserDefaults.standard.set(emulateTags, forKey: "emulateTags") }
  }
  @Published var imagesEnabled: Bool {
    didSet { UserDefaults.standard.set(imagesEnabled, forKey: "imagesEnabled") }
  }
  @Published var imageMode: String {
    didSet { UserDefaults.standard.set(imageMode, forKey: "imageMode") }
  }
  @Published var imageWidth: String {
    didSet { UserDefaults.standard.set(imageWidth, forKey: "imageWidth") }
  }
  @Published var userAgent: String {
    didSet { UserDefaults.standard.set(userAgent, forKey: "userAgent") }
  }
  @Published var jsMode: String {
    didSet { UserDefaults.standard.set(jsMode, forKey: "jsMode") }
  }

  @Published private(set) var isRunning: Bool = false
  @Published private(set) var activeHttpPort: UInt16 = 0
  @Published private(set) var activeCnpPort: UInt16 = 0
  @Published private(set) var lastError: String?
  @Published private(set) var detectedLanIPv4: String?

  private var handle: OpaquePointer?

  init() {
    let d = UserDefaults.standard
    self.bindAddress = d.string(forKey: "bindAddress") ?? "127.0.0.1"
    self.httpPortText = d.string(forKey: "httpPortText") ?? "8080"
    self.cnpEnabled = d.object(forKey: "cnpEnabled") as? Bool ?? true
    self.cnpPortText = d.string(forKey: "cnpPortText") ?? "6400"
    self.clientAllowCsv = d.string(forKey: "clientAllowCsv") ?? ""
    self.httpsUpgrade = d.object(forKey: "httpsUpgrade") as? Bool ?? true
    self.emulateTags = d.object(forKey: "emulateTags") as? Bool ?? true
    self.imagesEnabled = d.object(forKey: "imagesEnabled") as? Bool ?? true
    self.imageMode = d.string(forKey: "imageMode") ?? "petscii"
    self.imageWidth = d.string(forKey: "imageWidth") ?? "auto"
    self.userAgent = d.string(forKey: "userAgent") ?? "mobile"
    self.jsMode = d.string(forKey: "jsMode") ?? "lite"
    refreshDetectedLanIP()
  }

  deinit {
    stop()
  }

  func refreshDetectedLanIP() {
    detectedLanIPv4 = Self.findPrimaryLanIPv4()
  }

  func useLoopbackPreset() {
    bindAddress = "127.0.0.1"
    clientAllowCsv = ""
    if isRunning { restart() }
  }

  func useHomeLanPreset() {
    refreshDetectedLanIP()
    guard let ip = detectedLanIPv4 else {
      lastError = "No active IPv4 LAN interface detected."
      return
    }
    bindAddress = ip
    let octets = ip.split(separator: ".")
    if octets.count == 4 {
      clientAllowCsv = "\(octets[0]).\(octets[1]).\(octets[2]).0/24"
    }
    if isRunning { restart() }
  }

  func start() {
    stop()
    lastError = nil

    guard let httpPort = UInt16(httpPortText.trimmingCharacters(in: .whitespaces)), httpPort > 0 else {
      lastError = "HTTP Port must be between 1 and 65535."
      return
    }
    var cnpPort: UInt16 = 0
    if cnpEnabled {
      guard let parsed = UInt16(cnpPortText.trimmingCharacters(in: .whitespaces)), parsed > 0 else {
        lastError = "C64 OS CNP Port must be between 1 and 65535."
        return
      }
      cnpPort = parsed
    }

    var opts = bs_proxy_options_t()
    bs_proxy_default_options(&opts)
    opts.port = httpPort
    opts.cnp_enabled = cnpEnabled ? 1 : 0
    opts.cnp_port = cnpPort
    opts.https_upgrade = httpsUpgrade ? 1 : 0
    opts.emulate_tags = emulateTags ? 1 : 0
    opts.images_enabled = imagesEnabled ? 1 : 0

    var errBuf = [CChar](repeating: 0, count: 512)
    let created: OpaquePointer? = bindAddress.withCString { bindPtr in
      clientAllowCsv.withCString { allowPtr in
        imageMode.withCString { imgModePtr in
          imageWidth.withCString { imgWidthPtr in
            userAgent.withCString { uaPtr in
              jsMode.withCString { jsPtr in
                opts.bind_address = bindPtr
                opts.client_allow_csv = allowPtr
                opts.image_mode = imgModePtr
                opts.image_width = imgWidthPtr
                opts.user_agent = uaPtr
                opts.js_mode = jsPtr
                return bs_proxy_create(&opts, &errBuf, errBuf.count)
              }
            }
          }
        }
      }
    }

    guard let h = created else {
      lastError = String(cString: errBuf)
      return
    }
    if bs_proxy_start(h, &errBuf, errBuf.count) == 0 {
      lastError = String(cString: errBuf)
      bs_proxy_destroy(h)
      return
    }

    handle = h
    isRunning = bs_proxy_is_running(h) != 0
    activeHttpPort = bs_proxy_bound_port(h)
    activeCnpPort = bs_proxy_bound_cnp_port(h)
  }

  func stop() {
    if let h = handle {
      bs_proxy_stop(h)
      bs_proxy_destroy(h)
      handle = nil
    }
    isRunning = false
    activeHttpPort = 0
    activeCnpPort = 0
  }

  func restart() {
    stop()
    start()
  }

  func copyCommodoreSetupInfo() {
    let host = bindAddress
    let httpP = isRunning ? activeHttpPort : (UInt16(httpPortText) ?? 8080)
    var lines = [
      "BreadSurf 64/128 Setup -> Proxy IP: \(host)  Port: \(httpP)"
    ]
    if cnpEnabled {
      let cnpP = isRunning ? activeCnpPort : (UInt16(cnpPortText) ?? 6400)
      lines.append("C64 OS Utilities -> Network -> CNP -> Host: \(host)  Port: \(cnpP)")
    }
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
  }

  private static func findPrimaryLanIPv4() -> String? {
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
    defer { freeifaddrs(ifaddr) }

    var fallback: String?
    var ptr: UnsafeMutablePointer<ifaddrs>? = first
    while let cur = ptr {
      let flags = Int32(cur.pointee.ifa_flags)
      let isUp = (flags & IFF_UP) != 0
      let isLoopback = (flags & IFF_LOOPBACK) != 0
      if isUp && !isLoopback, let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
        var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &hostname, socklen_t(hostname.count), nil, 0, NI_NUMERICHOST) == 0 {
          let ip = String(cString: hostname)
          let name = String(cString: cur.pointee.ifa_name)
          if name == "en0" || name == "en1" {
            return ip
          }
          if fallback == nil { fallback = ip }
        }
      }
      ptr = cur.pointee.ifa_next
    }
    return fallback
  }
}

struct ProxyControlView: View {
  @ObservedObject var controller: ProxyController

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      HStack {
        Image(systemName: controller.isRunning ? "dot.radiowaves.left.and.right" : "network.slash")
          .foregroundStyle(controller.isRunning ? .green : .secondary)
          .font(.title2)
        VStack(alignment: .leading, spacing: 2) {
          Text("Retro Net Proxy")
            .font(.headline)
          Text(statusSubtitle)
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        Spacer()
        Button(controller.isRunning ? "Stop" : "Start") {
          if controller.isRunning {
            controller.stop()
          } else {
            controller.start()
          }
        }
        .buttonStyle(.borderedProminent)
        .tint(controller.isRunning ? .red : .accentColor)
      }

      if let err = controller.lastError, !err.isEmpty {
        Text(err)
          .font(.caption)
          .foregroundStyle(.red)
          .fixedSize(horizontal: false, vertical: true)
      }

      Divider()

      GroupBox("Network & C64 OS CNP") {
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 8) {
            Button("Loopback (127.0.0.1)") { controller.useLoopbackPreset() }
            Button(lanButtonLabel) { controller.useHomeLanPreset() }
              .disabled(controller.detectedLanIPv4 == nil)
          }
          .controlSize(.small)

          HStack {
            Text("Bind IPv4:").frame(width: 96, alignment: .trailing)
            TextField("127.0.0.1", text: $controller.bindAddress)
              .textFieldStyle(.roundedBorder)
            Text("Port:")
            TextField("8080", text: $controller.httpPortText)
              .textFieldStyle(.roundedBorder)
              .frame(width: 66)
          }

          HStack {
            Toggle("C64 OS CNP Server", isOn: $controller.cnpEnabled)
            Spacer()
            Text("CNP Port:")
            TextField("6400", text: $controller.cnpPortText)
              .textFieldStyle(.roundedBorder)
              .frame(width: 66)
              .disabled(!controller.cnpEnabled)
          }

          HStack {
            Text("Client Allow:").frame(width: 96, alignment: .trailing)
            TextField("e.g. 192.168.1.0/24 (optional)", text: $controller.clientAllowCsv)
              .textFieldStyle(.roundedBorder)
          }

          if controller.bindAddress != "127.0.0.1" && controller.clientAllowCsv.trimmingCharacters(in: .whitespaces).isEmpty {
            Text("Tip: Set Client Allow (e.g. 192.168.1.0/24) when binding a LAN IP.")
              .font(.caption2)
              .foregroundStyle(.orange)
          }
        }
        .padding(4)
      }

      GroupBox("Web & Image Lowering") {
        VStack(alignment: .leading, spacing: 8) {
          HStack {
            Picker("User-Agent:", selection: $controller.userAgent) {
              Text("BreadSurf").tag("breadsurf")
              Text("Mobile").tag("mobile")
              Text("Desktop").tag("desktop")
            }
            Picker("JS Mode:", selection: $controller.jsMode) {
              Text("Off").tag("off")
              Text("Lite").tag("lite")
              Text("Hardware").tag("hardware")
            }
          }
          HStack {
            Picker("Images:", selection: $controller.imageMode) {
              Text("Off").tag("off")
              Text("ASCII").tag("ascii")
              Text("PETSCII").tag("petscii")
            }
            Picker("Width:", selection: $controller.imageWidth) {
              Text("Auto").tag("auto")
              Text("20").tag("20")
              Text("32").tag("32")
              Text("38").tag("38")
              Text("76").tag("76")
            }
          }
          HStack(spacing: 14) {
            Toggle("HTTPS Upgrade", isOn: $controller.httpsUpgrade)
            Toggle("HTML Tags", isOn: $controller.emulateTags)
            Toggle("Image Links", isOn: $controller.imagesEnabled)
          }
        }
        .padding(4)
      }

      HStack {
        if controller.isRunning {
          Button("Apply & Restart") { controller.restart() }
        }
        Button("Copy C64 / C64 OS Info") { controller.copyCommodoreSetupInfo() }
        Spacer()
        Button("Quit") {
          controller.stop()
          NSApplication.shared.terminate(nil)
        }
      }
      .controlSize(.small)
    }
    .padding(14)
    .frame(width: 430)
  }

  private var statusSubtitle: String {
    if !controller.isRunning {
      return "Stopped (Loopback & LAN SSRF-hardened gateway)"
    }
    if controller.activeCnpPort > 0 {
      return "Listening HTTP \(controller.bindAddress):\(controller.activeHttpPort) • CNP :\(controller.activeCnpPort)"
    }
    return "Listening HTTP \(controller.bindAddress):\(controller.activeHttpPort)"
  }

  private var lanButtonLabel: String {
    if let ip = controller.detectedLanIPv4 {
      return "Home LAN (\(ip))"
    }
    return "Home LAN"
  }
}

@main
struct RetroNetProxyApp: App {
  @StateObject private var controller = ProxyController()

  var body: some Scene {
    WindowGroup("Retro Net Proxy") {
      ProxyControlView(controller: controller)
    }
    .windowResizability(.contentSize)

    MenuBarExtra {
      ProxyControlView(controller: controller)
    } label: {
      Label(
        "Retro Net Proxy",
        systemImage: controller.isRunning ? "network" : "network.slash"
      )
    }
    .menuBarExtraStyle(.window)
  }
}
