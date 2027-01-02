import AppKit
import CoreGraphics
import Foundation

let outputPath = CommandLine.arguments.count > 1
    ? CommandLine.arguments[1]
    : "/tmp/wirebeam-icon-1024.png"

let canvasSize = 1024
let squircleRect = CGRect(x: 100, y: 100, width: 824, height: 824)
let cornerRadius: CGFloat = 185
let svgSize: CGFloat = 64
let scale = squircleRect.width / svgSize

func mapSVG(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
    CGPoint(
        x: squircleRect.minX + x * scale,
        y: squircleRect.minY + (svgSize - y) * scale
    )
}

func color(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
    CGColor(colorSpace: colorSpace, components: [r / 255.0, g / 255.0, b / 255.0, a])!
}

guard let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil,
    pixelsWide: canvasSize,
    pixelsHigh: canvasSize,
    bitsPerSample: 8,
    samplesPerPixel: 4,
    hasAlpha: true,
    isPlanar: false,
    colorSpaceName: .deviceRGB,
    bytesPerRow: 0,
    bitsPerPixel: 0
) else {
    fputs("Failed to create bitmap image rep\n", stderr)
    exit(1)
}
rep.size = NSSize(width: canvasSize, height: canvasSize)

guard let nsCtx = NSGraphicsContext(bitmapImageRep: rep) else {
    fputs("Failed to create graphics context\n", stderr)
    exit(1)
}

let ctx = nsCtx.cgContext
let colorSpace = CGColorSpaceCreateDeviceRGB()

NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = nsCtx

// Clear to transparent
ctx.clear(CGRect(x: 0, y: 0, width: canvasSize, height: canvasSize))

let squirclePath = CGPath(
    roundedRect: squircleRect,
    cornerWidth: cornerRadius,
    cornerHeight: cornerRadius,
    transform: nil
)

// Subtle drop shadow behind the squircle
ctx.saveGState()
ctx.setShadow(
    offset: CGSize(width: 0, height: -12),
    blur: 24,
    color: color(0, 0, 0, 0.35)
)
ctx.setFillColor(color(9, 9, 11, 1.0))
ctx.addPath(squirclePath)
ctx.fillPath()
ctx.restoreGState()

// Clip to squircle for gradient fill, border, glow, and brand mark
ctx.saveGState()
ctx.addPath(squirclePath)
ctx.clip()

// Dark vertical linear gradient (#1c1c22 top -> #09090b bottom)
let gradientColors = [
    color(28, 28, 34, 1.0),
    color(9, 9, 11, 1.0),
] as CFArray
let gradientLocations: [CGFloat] = [0.0, 1.0]
if let gradient = CGGradient(
    colorsSpace: colorSpace,
    colors: gradientColors,
    locations: gradientLocations
) {
    ctx.drawLinearGradient(
        gradient,
        start: CGPoint(x: squircleRect.midX, y: squircleRect.maxY),
        end: CGPoint(x: squircleRect.midX, y: squircleRect.minY),
        options: []
    )
}

// Soft blue outer glow behind the top-right node dot
let dotCenter = mapSVG(49, 20)
let glowColors = [
    color(59, 130, 246, 0.45),
    color(59, 130, 246, 0.14),
    color(59, 130, 246, 0.0),
] as CFArray
let glowLocations: [CGFloat] = [0.0, 0.45, 1.0]
if let glow = CGGradient(
    colorsSpace: colorSpace,
    colors: glowColors,
    locations: glowLocations
) {
    ctx.drawRadialGradient(
        glow,
        startCenter: dotCenter,
        startRadius: 0,
        endCenter: dotCenter,
        endRadius: 12.0 * scale,
        options: []
    )
}

// Wirebeam W mark: M15 20 L23.5 44 L32 25 L40.5 44 L49 20
let wPath = CGMutablePath()
wPath.move(to: mapSVG(15, 20))
wPath.addLine(to: mapSVG(23.5, 44))
wPath.addLine(to: mapSVG(32, 25))
wPath.addLine(to: mapSVG(40.5, 44))
wPath.addLine(to: mapSVG(49, 20))

ctx.setStrokeColor(color(255, 255, 255, 1.0))
ctx.setLineWidth(5.4 * scale)
ctx.setLineCap(.round)
ctx.setLineJoin(.round)
ctx.addPath(wPath)
ctx.strokePath()

// Signature blue node dot at SVG (49, 20)
let dotRadius = 4.2 * scale
let dotRect = CGRect(
    x: dotCenter.x - dotRadius,
    y: dotCenter.y - dotRadius,
    width: dotRadius * 2,
    height: dotRadius * 2
)
ctx.setFillColor(color(37, 99, 235, 1.0))
ctx.fillEllipse(in: dotRect)

// Subtle inner 2px border stroke for crisp contrast on dark Docks
let innerBorderRect = squircleRect.insetBy(dx: 1.0, dy: 1.0)
let innerBorderPath = CGPath(
    roundedRect: innerBorderRect,
    cornerWidth: cornerRadius - 1.0,
    cornerHeight: cornerRadius - 1.0,
    transform: nil
)
ctx.setStrokeColor(color(255, 255, 255, 0.14))
ctx.setLineWidth(2.0)
ctx.addPath(innerBorderPath)
ctx.strokePath()

ctx.restoreGState()
NSGraphicsContext.restoreGraphicsState()

guard let pngData = rep.representation(using: .png, properties: [:]) else {
    fputs("Failed to encode PNG\n", stderr)
    exit(1)
}

do {
    let url = URL(fileURLWithPath: outputPath)
    try pngData.write(to: url, options: .atomic)
    print("Wrote \(canvasSize)x\(canvasSize) icon to \(outputPath)")
} catch {
    fputs("Failed to write PNG: \(error.localizedDescription)\n", stderr)
    exit(1)
}
