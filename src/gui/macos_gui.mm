/*
  Unlocker.app -- Native macOS AppKit Desktop UI (Zero WebKit, Pure Cocoa + CoreAnimation)
  Features:
    - Clean light macOS window (580x156 collapsed, smoothly expands to 580x410 when locks exist)
    - Native CoreGraphics AI-gradient vector logo & CAGradientLayer Scan button
    - Real Finder/Dock app icons via NSWorkspace iconForFile: for each locking process card
    - Native NSOpenPanel (Files & Folders), Drag & Drop anywhere on window & Dock icon
    - Finder Services / Quick Action handler (NSServices in Info.plist)
    - Bilingual EN / 中文 live toggle
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#if defined(__APPLE__)

#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>

#include "../../unlocker.hpp"

#include <string>
#include <vector>

static NSColor* ColorRgb(CGFloat r, CGFloat g, CGFloat b, CGFloat a = 1.0) {
    return [NSColor colorWithSRGBRed:r / 255.0 green:g / 255.0 blue:b / 255.0 alpha:a];
}

static void DrawUnlockerLogoInRect(NSRect b) {
    NSBezierPath* bg = [NSBezierPath bezierPathWithRoundedRect:b xRadius:b.size.width * 0.28 yRadius:b.size.height * 0.28];
    NSGradient* grad = [[NSGradient alloc] initWithColors:@[
        ColorRgb(0x3B, 0x5B, 0xFF),
        ColorRgb(0x7C, 0x3A, 0xED),
        ColorRgb(0x06, 0xB6, 0xD4)
    ]];
    [grad drawInBezierPath:bg angle:-45.0];

    CGFloat s = b.size.width / 28.0;
    CGFloat ox = b.origin.x;
    CGFloat oy = b.origin.y;
    [[NSColor whiteColor] setStroke];
    [[NSColor whiteColor] setFill];

    // Unlocked shackle arc
    NSBezierPath* shackle = [NSBezierPath bezierPath];
    shackle.lineWidth = 2.2 * s;
    shackle.lineCapStyle = NSLineCapStyleRound;
    CGFloat cx = ox + b.size.width * 0.5;
    CGFloat cy = oy + b.size.height * 0.56;
    [shackle moveToPoint:NSMakePoint(cx - 4.2 * s, cy - 1.5 * s)];
    [shackle lineToPoint:NSMakePoint(cx - 4.2 * s, cy + 1.5 * s)];
    [shackle appendBezierPathWithArcWithCenter:NSMakePoint(cx, cy + 1.5 * s)
                                        radius:4.2 * s
                                    startAngle:180.0
                                      endAngle:25.0
                                     clockwise:YES];
    [shackle stroke];

    // Lock body
    NSRect body = NSMakeRect(cx - 6.5 * s, oy + b.size.height * 0.21, 13.0 * s, 9.5 * s);
    [[NSBezierPath bezierPathWithRoundedRect:body xRadius:2.6 * s yRadius:2.6 * s] fill];

    // Keyhole dot
    [ColorRgb(0x3B, 0x5B, 0xFF) setFill];
    NSRect dot = NSMakeRect(cx - 1.6 * s, oy + b.size.height * 0.32, 3.2 * s, 3.2 * s);
    [[NSBezierPath bezierPathWithOvalInRect:dot] fill];
}

static NSImage* BuildUnlockerAppIcon(CGFloat size) {
    NSImage* img = [[NSImage alloc] initWithSize:NSMakeSize(size, size)];
    [img lockFocus];
    CGFloat pad = size * 0.09;
    DrawUnlockerLogoInRect(NSMakeRect(pad, pad, size - pad * 2.0, size - pad * 2.0));
    [img unlockFocus];
    return img;
}

// Vector AI-gradient Unlocker brand badge (28x28)
@interface UnlockerLogoView : NSView
@end

@implementation UnlockerLogoView
- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    DrawUnlockerLogoInRect(self.bounds);
}
@end

// Flipped container so cards stack top-to-bottom cleanly
@interface UnlockerFlippedView : NSView
@end
@implementation UnlockerFlippedView
- (BOOL)isFlipped { return YES; }
@end

// Pill button with custom background/border/gradient support
@interface UnlockerPillButton : NSButton
@property (strong) NSColor* bgColor;
@property (strong) NSColor* borderColor;
@property (assign) CGFloat cornerRadiusValue;
@property (assign) BOOL useAiGradient;
@property (strong) CAGradientLayer* gradLayer;
@end

@implementation UnlockerPillButton
- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.bordered = NO;
        self.wantsLayer = YES;
        self.cornerRadiusValue = 8.0;
        self.layer.cornerRadius = 8.0;
        self.layer.masksToBounds = YES;
    }
    return self;
}
- (void)layout {
    [super layout];
    self.layer.cornerRadius = self.cornerRadiusValue;
    if (self.useAiGradient) {
        if (!self.gradLayer) {
            self.gradLayer = [CAGradientLayer layer];
            self.gradLayer.colors = @[
                (__bridge id)ColorRgb(0x3B, 0x5B, 0xFF).CGColor,
                (__bridge id)ColorRgb(0x7C, 0x3A, 0xED).CGColor,
                (__bridge id)ColorRgb(0x06, 0xB6, 0xD4).CGColor
            ];
            self.gradLayer.startPoint = CGPointMake(0.0, 0.5);
            self.gradLayer.endPoint = CGPointMake(1.0, 0.5);
            [self.layer insertSublayer:self.gradLayer atIndex:0];
        }
        self.gradLayer.frame = self.bounds;
    } else {
        if (self.bgColor) self.layer.backgroundColor = self.bgColor.CGColor;
        if (self.borderColor) {
            self.layer.borderWidth = 1.0;
            self.layer.borderColor = self.borderColor.CGColor;
        } else {
            self.layer.borderWidth = 0.0;
        }
    }
}
@end

@class UnlockerAppDelegate;

@interface UnlockerRootView : NSView
@property (weak) UnlockerAppDelegate* delegateRef;
@end

@interface UnlockerAppDelegate : NSObject <NSApplicationDelegate, NSTextFieldDelegate>
@property (strong) NSWindow* window;
@property (strong) UnlockerRootView* rootView;
@property (strong) NSTextField* pathField;
@property (strong) UnlockerPillButton* browseBtn;
@property (strong) UnlockerPillButton* scanBtn;
@property (strong) UnlockerPillButton* langBtn;

@property (strong) NSView* statusPill;
@property (strong) NSTextField* statusLabel;

@property (strong) NSScrollView* scrollView;
@property (strong) UnlockerFlippedView* cardsContainer;

@property (strong) NSView* bottomBar;
@property (strong) UnlockerPillButton* unlockAllBtn;
@property (strong) UnlockerPillButton* deleteBtn;
@property (strong) UnlockerPillButton* renameBtn;
@property (strong) UnlockerPillButton* killBtn;

@property (copy)   NSString* initialPath;
@property (assign) BOOL isChinese;
@property (assign) BOOL isBusy;

- (void)handleDroppedPath:(NSString*)path;
@end

@implementation UnlockerRootView
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    if ([[sender draggingPasteboard] canReadObjectForClasses:@[[NSURL class]]
                                                     options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}]) {
        return NSDragOperationCopy;
    }
    return NSDragOperationNone;
}
- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    NSArray<NSURL*>* urls = [[sender draggingPasteboard] readObjectsForClasses:@[[NSURL class]]
                                                                      options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    if (urls.count > 0 && urls.firstObject.path.length > 0) {
        [self.delegateRef handleDroppedPath:urls.firstObject.path];
        return YES;
    }
    return NO;
}
@end

namespace {
    static constexpr CGFloat kWinWidth       = 580.0;
    static constexpr CGFloat kCollapsedH     = 156.0;
    static constexpr CGFloat kExpandedH      = 410.0;
}

@implementation UnlockerAppDelegate {
    std::vector<unlocker::LockEntry> _locks;
}

- (NSString*)trEn:(NSString*)en zh:(NSString*)zh {
    return self.isChinese ? zh : en;
}

- (void)setBtnTitle:(NSButton*)btn text:(NSString*)text color:(NSColor*)color font:(NSFont*)font {
    NSMutableParagraphStyle* ps = [[NSMutableParagraphStyle alloc] init];
    ps.alignment = NSTextAlignmentCenter;
    btn.attributedTitle = [[NSAttributedString alloc] initWithString:text attributes:@{
        NSForegroundColorAttributeName: color,
        NSFontAttributeName: font,
        NSParagraphStyleAttributeName: ps
    }];
}

- (void)applyLocalizedText {
    self.pathField.placeholderString = [self trEn:@"Drop file or folder here, or paste path..."
                                               zh:@"拖入文件或文件夹，或粘贴路径..."];
    [self setBtnTitle:self.browseBtn
                 text:[self trEn:@"Browse" zh:@"浏览..."]
                color:ColorRgb(0x33, 0x41, 0x55)
                 font:[NSFont systemFontOfSize:12 weight:NSFontWeightMedium]];
    [self setBtnTitle:self.scanBtn
                 text:[self trEn:@"Scan" zh:@"检查占用"]
                color:[NSColor whiteColor]
                 font:[NSFont systemFontOfSize:13 weight:NSFontWeightSemibold]];
    [self setBtnTitle:self.langBtn
                 text:@"EN / 中文"
                color:ColorRgb(0x47, 0x55, 0x69)
                 font:[NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium]];
    [self setBtnTitle:self.unlockAllBtn
                 text:[self trEn:@"Unlock All" zh:@"全部解锁"]
                color:[NSColor whiteColor]
                 font:[NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold]];
    [self setBtnTitle:self.deleteBtn
                 text:[self trEn:@"Delete" zh:@"强制删除"]
                color:ColorRgb(0xE1, 0x1D, 0x48)
                 font:[NSFont systemFontOfSize:12 weight:NSFontWeightMedium]];
    [self setBtnTitle:self.renameBtn
                 text:[self trEn:@"Rename..." zh:@"重命名..."]
                color:ColorRgb(0x33, 0x41, 0x55)
                 font:[NSFont systemFontOfSize:12 weight:NSFontWeightMedium]];
    [self setBtnTitle:self.killBtn
                 text:[self trEn:@"Kill" zh:@"结束进程"]
                color:ColorRgb(0xE1, 0x1D, 0x48)
                 font:[NSFont systemFontOfSize:12 weight:NSFontWeightMedium]];
}

- (void)resizeWindowHeight:(CGFloat)targetH {
    NSRect frame = self.window.frame;
    if (fabs(frame.size.height - targetH) < 1.0) return;
    CGFloat delta = targetH - frame.size.height;
    frame.origin.y -= delta;
    frame.size.height = targetH;
    [self.window setFrame:frame display:YES animate:YES];
}

- (void)showStatusPill:(NSString*)text isError:(BOOL)isError {
    self.scrollView.hidden = YES;
    self.bottomBar.hidden = YES;
    self.statusPill.hidden = NO;
    self.statusLabel.stringValue = text;
    if (isError) {
        self.statusPill.layer.backgroundColor = ColorRgb(0xFF, 0xF1, 0xF2).CGColor;
        self.statusPill.layer.borderColor = ColorRgb(0xFD, 0xA4, 0xAF).CGColor;
        self.statusLabel.textColor = ColorRgb(0xBE, 0x12, 0x3C);
    } else {
        self.statusPill.layer.backgroundColor = ColorRgb(0xEC, 0xFD, 0xF5).CGColor;
        self.statusPill.layer.borderColor = ColorRgb(0xA7, 0xF3, 0xD0).CGColor;
        self.statusLabel.textColor = ColorRgb(0x04, 0x78, 0x57);
    }
    [self resizeWindowHeight:kCollapsedH];
}

- (NSString*)kindLabelForEntry:(const unlocker::LockEntry&)e {
    if (e.is_orphan_mmf) return [self trEn:@"Orphan MMF" zh:@"孤立 MMF"];
    switch (e.kind) {
        case unlocker::LockKind::FileHandle:       return [self trEn:@"File Handle" zh:@"文件句柄"];
        case unlocker::LockKind::CurrentDirectory: return [self trEn:@"Dir / CWD" zh:@"目录占用"];
        case unlocker::LockKind::MemoryMapView:    return [self trEn:@"mmap View" zh:@"内存映射"];
        case unlocker::LockKind::LoadedModule:     return [self trEn:@"Dylib" zh:@"动态库"];
        case unlocker::LockKind::ExecutableImage:  return [self trEn:@"Executable" zh:@"运行程序"];
        case unlocker::LockKind::AdvisoryLock:     return [self trEn:@"Advisory Lock" zh:@"文件锁"];
        case unlocker::LockKind::KernelService:    return [self trEn:@"Mount / Svc" zh:@"挂载/服务"];
        default:                                   return @"Lock";
    }
}

- (void)rebuildCards {
    for (NSView* sub in [self.cardsContainer.subviews copy]) {
        [sub removeFromSuperview];
    }
    if (_locks.empty()) return;

    self.statusPill.hidden = YES;
    self.scrollView.hidden = NO;
    self.bottomBar.hidden = NO;
    [self resizeWindowHeight:kExpandedH];

    CGFloat cardW = kWinWidth - 40.0;
    CGFloat y = 0.0;
    NSWorkspace* ws = [NSWorkspace sharedWorkspace];

    for (size_t i = 0; i < _locks.size(); ++i) {
        const auto& e = _locks[i];
        NSView* card = [[NSView alloc] initWithFrame:NSMakeRect(0, y, cardW, 56)];
        card.wantsLayer = YES;
        card.layer.backgroundColor = [NSColor whiteColor].CGColor;
        card.layer.cornerRadius = 10.0;
        card.layer.borderWidth = 1.0;
        card.layer.borderColor = ColorRgb(0xE2, 0xE8, 0xF0).CGColor;

        NSImage* icon = nil;
        NSString* pname = nil;
        if (!e.process_path.empty()) {
            NSString* exePath = [NSString stringWithUTF8String:e.process_path.c_str()];
            if (exePath) {
                NSRange appRange = [exePath rangeOfString:@".app/"];
                if (appRange.location != NSNotFound) {
                    NSString* appBundlePath = [exePath substringToIndex:appRange.location + 4];
                    icon = [ws iconForFile:appBundlePath];
                    NSBundle* appBundle = [NSBundle bundleWithPath:appBundlePath];
                    NSString* disp = [appBundle objectForInfoDictionaryKey:@"CFBundleDisplayName"];
                    if (!disp.length) disp = [appBundle objectForInfoDictionaryKey:@"CFBundleName"];
                    if (!disp.length) disp = [[appBundlePath lastPathComponent] stringByDeletingPathExtension];
                    if (disp.length) pname = disp;
                }
                if (!icon) icon = [ws iconForFile:exePath];
            }
        }
        if ((!icon || !pname) && e.pid > 0) {
            NSRunningApplication* ra = [NSRunningApplication runningApplicationWithProcessIdentifier:(pid_t)e.pid];
            if (ra) {
                if (!icon && ra.icon) icon = ra.icon;
                if (!pname && ra.localizedName.length) pname = ra.localizedName;
            }
        }
        if (!icon) {
            icon = [NSImage imageNamed:NSImageNameApplicationIcon];
        }
        NSImageView* iv = [[NSImageView alloc] initWithFrame:NSMakeRect(12, 12, 32, 32)];
        iv.image = icon;
        [card addSubview:iv];

        if (!pname.length) {
            pname = e.process_name.empty() ? @"Process" : [NSString stringWithUTF8String:e.process_name.c_str()];
        }
        NSTextField* titleLbl = [NSTextField labelWithString:pname ?: @"Process"];
        titleLbl.frame = NSMakeRect(54, 30, 260, 18);
        titleLbl.font = [NSFont systemFontOfSize:13 weight:NSFontWeightSemibold];
        titleLbl.textColor = ColorRgb(0x0F, 0x17, 0x2A);
        titleLbl.lineBreakMode = NSLineBreakByTruncatingTail;
        [card addSubview:titleLbl];

        std::string subStr = (e.pid > 0 ? ("PID " + std::to_string(e.pid) + "  •  ") : "") +
                             (e.locked_path.empty() ? e.detail : e.locked_path);
        NSString* subNs = [NSString stringWithUTF8String:subStr.c_str()];
        NSTextField* subLbl = [NSTextField labelWithString:subNs ?: @""];
        subLbl.frame = NSMakeRect(54, 10, 260, 16);
        subLbl.font = [NSFont systemFontOfSize:11 weight:NSFontWeightRegular];
        subLbl.textColor = ColorRgb(0x64, 0x74, 0x8B);
        subLbl.lineBreakMode = NSLineBreakByTruncatingMiddle;
        [card addSubview:subLbl];

        // Kind badge (pill container + centered label)
        NSView* badgeBox = [[NSView alloc] initWithFrame:NSMakeRect(cardW - 180, 17, 96, 22)];
        badgeBox.wantsLayer = YES;
        badgeBox.layer.cornerRadius = 6.0;
        badgeBox.layer.backgroundColor = ColorRgb(0xEF, 0xF6, 0xFF).CGColor;
        NSTextField* badge = [NSTextField labelWithString:[self kindLabelForEntry:e]];
        badge.frame = NSMakeRect(4, 3, 88, 15);
        badge.alignment = NSTextAlignmentCenter;
        badge.font = [NSFont systemFontOfSize:11 weight:NSFontWeightMedium];
        badge.textColor = ColorRgb(0x25, 0x63, 0xEB);
        [badgeBox addSubview:badge];
        [card addSubview:badgeBox];

        // Single-entry Unlock button
        UnlockerPillButton* ubtn = [[UnlockerPillButton alloc] initWithFrame:NSMakeRect(cardW - 76, 14, 64, 28)];
        ubtn.bgColor = ColorRgb(0xF8, 0xFA, 0xFC);
        ubtn.borderColor = ColorRgb(0xCB, 0xD5, 0xE1);
        ubtn.cornerRadiusValue = 7.0;
        ubtn.tag = static_cast<NSInteger>(i);
        ubtn.target = self;
        ubtn.action = @selector(onUnlockSingleClicked:);
        [self setBtnTitle:ubtn
                     text:[self trEn:@"Unlock" zh:@"解锁"]
                    color:ColorRgb(0x0F, 0x17, 0x2A)
                     font:[NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium]];
        [card addSubview:ubtn];

        [self.cardsContainer addSubview:card];
        y += 64.0;
    }
    self.cardsContainer.frame = NSMakeRect(0, 0, cardW, MAX(y, self.scrollView.bounds.size.height));
    [self.cardsContainer scrollPoint:NSMakePoint(0, 0)];
}

- (void)applicationDidFinishLaunching:(NSNotification*)notification {
    (void)notification;
    [NSApp setApplicationIconImage:BuildUnlockerAppIcon(256.0)];
    NSArray<NSString*>* langs = [NSLocale preferredLanguages];
    self.isChinese = (langs.count > 0 && [langs.firstObject hasPrefix:@"zh"]);

    NSRect frame = NSMakeRect(0, 0, kWinWidth, kCollapsedH);
    NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                              NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskFullSizeContentView;
    self.window = [[NSWindow alloc] initWithContentRect:frame
                                              styleMask:style
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"Unlocker";
    self.window.titleVisibility = NSWindowTitleHidden;
    self.window.titlebarAppearsTransparent = YES;
    self.window.appearance = [NSAppearance appearanceNamed:NSAppearanceNameAqua];
    self.window.backgroundColor = ColorRgb(0xF8, 0xFA, 0xFC);
    [self.window center];

    self.rootView = [[UnlockerRootView alloc] initWithFrame:self.window.contentView.bounds];
    self.rootView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    self.rootView.delegateRef = self;
    [self.rootView registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
    [self.window setContentView:self.rootView];

    // Header: Logo + Title (offset past macOS traffic-light buttons) + EN/中文 toggle
    UnlockerLogoView* logo = [[UnlockerLogoView alloc] initWithFrame:NSMakeRect(82, 118, 26, 26)];
    logo.autoresizingMask = NSViewMinYMargin;
    [self.rootView addSubview:logo];

    NSTextField* appTitle = [NSTextField labelWithString:@"Unlocker"];
    appTitle.frame = NSMakeRect(116, 120, 140, 22);
    appTitle.font = [NSFont systemFontOfSize:15 weight:NSFontWeightBold];
    appTitle.textColor = ColorRgb(0x0F, 0x17, 0x2A);
    appTitle.autoresizingMask = NSViewMinYMargin;
    [self.rootView addSubview:appTitle];

    self.langBtn = [[UnlockerPillButton alloc] initWithFrame:NSMakeRect(kWinWidth - 96, 118, 76, 26)];
    self.langBtn.bgColor = [NSColor whiteColor];
    self.langBtn.borderColor = ColorRgb(0xE2, 0xE8, 0xF0);
    self.langBtn.cornerRadiusValue = 13.0;
    self.langBtn.autoresizingMask = NSViewMinYMargin;
    self.langBtn.target = self;
    self.langBtn.action = @selector(onToggleLang:);
    [self.rootView addSubview:self.langBtn];

    // Input box container
    NSView* inputBox = [[NSView alloc] initWithFrame:NSMakeRect(20, 62, kWinWidth - 134, 40)];
    inputBox.wantsLayer = YES;
    inputBox.layer.backgroundColor = [NSColor whiteColor].CGColor;
    inputBox.layer.cornerRadius = 10.0;
    inputBox.layer.borderWidth = 1.0;
    inputBox.layer.borderColor = ColorRgb(0xCB, 0xD5, 0xE1).CGColor;
    inputBox.autoresizingMask = NSViewMinYMargin;
    [self.rootView addSubview:inputBox];

    self.pathField = [[NSTextField alloc] initWithFrame:NSMakeRect(12, 9, inputBox.bounds.size.width - 98, 22)];
    self.pathField.bordered = NO;
    self.pathField.drawsBackground = NO;
    self.pathField.focusRingType = NSFocusRingTypeNone;
    self.pathField.wantsLayer = YES;
    self.pathField.layer.masksToBounds = YES;
    self.pathField.font = [NSFont systemFontOfSize:12.5];
    self.pathField.textColor = ColorRgb(0x0F, 0x17, 0x2A);
    self.pathField.usesSingleLineMode = YES;
    self.pathField.cell.wraps = NO;
    self.pathField.cell.scrollable = YES;
    self.pathField.lineBreakMode = NSLineBreakByTruncatingHead;
    self.pathField.delegate = self;
    self.pathField.target = self;
    self.pathField.action = @selector(onScanClicked:);
    [inputBox addSubview:self.pathField];

    self.browseBtn = [[UnlockerPillButton alloc] initWithFrame:NSMakeRect(inputBox.bounds.size.width - 78, 6, 70, 28)];
    self.browseBtn.bgColor = ColorRgb(0xF8, 0xFA, 0xFC);
    self.browseBtn.borderColor = ColorRgb(0xE2, 0xE8, 0xF0);
    self.browseBtn.cornerRadiusValue = 7.0;
    self.browseBtn.target = self;
    self.browseBtn.action = @selector(onBrowseClicked:);
    [inputBox addSubview:self.browseBtn];

    // AI-gradient Scan button
    self.scanBtn = [[UnlockerPillButton alloc] initWithFrame:NSMakeRect(kWinWidth - 104, 62, 84, 40)];
    self.scanBtn.useAiGradient = YES;
    self.scanBtn.cornerRadiusValue = 10.0;
    self.scanBtn.autoresizingMask = NSViewMinYMargin;
    self.scanBtn.target = self;
    self.scanBtn.action = @selector(onScanClicked:);
    [self.rootView addSubview:self.scanBtn];

    // Collapsed Status Pill
    self.statusPill = [[NSView alloc] initWithFrame:NSMakeRect(20, 18, kWinWidth - 40, 32)];
    self.statusPill.wantsLayer = YES;
    self.statusPill.layer.cornerRadius = 16.0;
    self.statusPill.layer.borderWidth = 1.0;
    self.statusPill.autoresizingMask = NSViewMinYMargin;
    [self.rootView addSubview:self.statusPill];

    self.statusLabel = [NSTextField labelWithString:@""];
    self.statusLabel.frame = NSMakeRect(14, 7, self.statusPill.bounds.size.width - 28, 18);
    self.statusLabel.font = [NSFont systemFontOfSize:12 weight:NSFontWeightMedium];
    [self.statusPill addSubview:self.statusLabel];

    // Expanded ScrollView for Process Cards (starts at height 0 in collapsed window so NSViewHeightSizable expands cleanly)
    self.scrollView = [[NSScrollView alloc] initWithFrame:NSMakeRect(20, 62, kWinWidth - 40, 0)];
    self.scrollView.hasVerticalScroller = YES;
    self.scrollView.drawsBackground = NO;
    self.scrollView.hidden = YES;
    self.scrollView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    self.cardsContainer = [[UnlockerFlippedView alloc] initWithFrame:NSMakeRect(0, 0, kWinWidth - 40, 0)];
    self.scrollView.documentView = self.cardsContainer;
    [self.rootView addSubview:self.scrollView];

    // Bottom Action Bar
    self.bottomBar = [[NSView alloc] initWithFrame:NSMakeRect(20, 16, kWinWidth - 40, 34)];
    self.bottomBar.hidden = YES;
    self.bottomBar.autoresizingMask = NSViewMaxYMargin;
    [self.rootView addSubview:self.bottomBar];

    self.unlockAllBtn = [[UnlockerPillButton alloc] initWithFrame:NSMakeRect(0, 0, 112, 34)];
    self.unlockAllBtn.bgColor = ColorRgb(0x10, 0xB9, 0x81);
    self.unlockAllBtn.cornerRadiusValue = 8.0;
    self.unlockAllBtn.target = self;
    self.unlockAllBtn.action = @selector(onUnlockAllClicked:);
    [self.bottomBar addSubview:self.unlockAllBtn];

    CGFloat rx = kWinWidth - 40;
    self.killBtn = [[UnlockerPillButton alloc] initWithFrame:NSMakeRect(rx - 78, 0, 78, 34)];
    self.killBtn.bgColor = ColorRgb(0xFF, 0xF1, 0xF2);
    self.killBtn.borderColor = ColorRgb(0xFD, 0xA4, 0xAF);
    self.killBtn.target = self;
    self.killBtn.action = @selector(onKillClicked:);
    [self.bottomBar addSubview:self.killBtn];

    self.renameBtn = [[UnlockerPillButton alloc] initWithFrame:NSMakeRect(rx - 172, 0, 86, 34)];
    self.renameBtn.bgColor = [NSColor whiteColor];
    self.renameBtn.borderColor = ColorRgb(0xCB, 0xD5, 0xE1);
    self.renameBtn.target = self;
    self.renameBtn.action = @selector(onRenameClicked:);
    [self.bottomBar addSubview:self.renameBtn];

    self.deleteBtn = [[UnlockerPillButton alloc] initWithFrame:NSMakeRect(rx - 260, 0, 80, 34)];
    self.deleteBtn.bgColor = ColorRgb(0xFF, 0xF1, 0xF2);
    self.deleteBtn.borderColor = ColorRgb(0xFD, 0xA4, 0xAF);
    self.deleteBtn.target = self;
    self.deleteBtn.action = @selector(onDeleteClicked:);
    [self.bottomBar addSubview:self.deleteBtn];

    [self applyLocalizedText];
    [self showStatusPill:[self trEn:@"● Ready — drop a file or folder to inspect locks"
                                 zh:@"● 就绪 — 拖入文件或文件夹即可检查占用"]
                 isError:NO];

    [NSApp setServicesProvider:self];
    NSUpdateDynamicServices();

    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];

    if (self.initialPath.length > 0) {
        self.pathField.stringValue = self.initialPath;
        [self.window makeFirstResponder:nil];
        [self runScan];
    }
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication*)sender {
    (void)sender;
    return YES;
}

- (void)handleDroppedPath:(NSString*)path {
    if (!path.length) return;
    self.pathField.stringValue = path;
    [self runScan];
}

- (void)application:(NSApplication*)sender openFiles:(NSArray<NSString*>*)filenames {
    (void)sender;
    if (filenames.count > 0) {
        [self handleDroppedPath:filenames.firstObject];
    }
    [NSApp replyToOpenOrPrint:NSApplicationDelegateReplySuccess];
}

// Finder right-click -> Services / Quick Actions -> "解除占用 (Unlocker)"
- (void)unlockSelectedFiles:(NSPasteboard*)pboard userData:(NSString*)userData error:(NSString**)error {
    (void)userData;
    (void)error;
    NSArray<NSURL*>* urls = [pboard readObjectsForClasses:@[[NSURL class]]
                                                  options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    if (urls.count > 0 && urls.firstObject.path.length > 0) {
        [self handleDroppedPath:urls.firstObject.path];
        [self.window makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];
    }
}

- (IBAction)onToggleLang:(id)sender {
    (void)sender;
    self.isChinese = !self.isChinese;
    [self applyLocalizedText];
    if (!_locks.empty()) {
        [self rebuildCards];
    } else {
        [self showStatusPill:[self trEn:@"● Ready — drop a file or folder to inspect locks"
                                     zh:@"● 就绪 — 拖入文件或文件夹即可检查占用"]
                     isError:NO];
    }
}

- (IBAction)onBrowseClicked:(id)sender {
    (void)sender;
    NSOpenPanel* panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = YES;
    panel.allowsMultipleSelection = NO;
    panel.title = [self trEn:@"Select File, Folder, or Volume" zh:@"选择文件、文件夹或挂载卷"];
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse resp) {
        if (resp == NSModalResponseOK && panel.URL.path.length > 0) {
            [self handleDroppedPath:panel.URL.path];
        }
    }];
}

- (IBAction)onScanClicked:(id)sender {
    (void)sender;
    [self runScan];
}

- (void)runScan {
    if (self.isBusy) return;
    NSString* raw = [self.pathField.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (raw.length == 0) {
        [self showStatusPill:[self trEn:@"● Please enter or drop a path first" zh:@"● 请先输入或拖入文件/文件夹路径"] isError:YES];
        return;
    }
    self.isBusy = YES;
    std::string targetPath(raw.UTF8String);
    [self showStatusPill:[self trEn:@"● Scanning locks..." zh:@"● 正在深度扫描占用..."] isError:NO];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        unlocker::ScanOptions sopts;
        sopts.mode = unlocker::UnlockMode::Auto;
        auto rep = unlocker::Scan(targetPath, sopts);

        dispatch_async(dispatch_get_main_queue(), ^{
            self.isBusy = NO;
            self->_locks = std::move(rep.discovered_locks);
            if (self->_locks.empty()) {
                NSString* msg = [NSString stringWithFormat:@"● %@ (%llu ms)",
                    [self trEn:@"No locks found — safe to delete or move" zh:@"未检测到占用 — 可安全删除或移动"],
                    static_cast<unsigned long long>(rep.elapsed_ms)];
                [self showStatusPill:msg isError:NO];
            } else {
                [self rebuildCards];
            }
        });
    });
}

- (std::string)shellQuote:(const std::string&)s {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

- (BOOL)runElevatedCliUnlock:(const std::string&)targetPath pid:(uint32_t)pid killMode:(BOOL)killMode errOut:(NSString**)errOut {
    std::string cli = "/usr/local/bin/unlocker";
    if (::access(cli.c_str(), X_OK) != 0) {
        cli = "/opt/homebrew/bin/unlocker";
    }
    if (::access(cli.c_str(), X_OK) != 0) {
        if (errOut) *errOut = [self trEn:@"CLI binary /usr/local/bin/unlocker not found." zh:@"未找到命令行工具 /usr/local/bin/unlocker。"];
        return NO;
    }
    std::string cmd = [self shellQuote:cli] + " --deep";
    if (pid > 0) cmd += " --pid " + std::to_string(pid);
    if (killMode) cmd += " --kill";
    cmd += " " + [self shellQuote:targetPath] + " --json";

    // Escape backslashes and double quotes for AppleScript string literal
    std::string asEscaped;
    for (char c : cmd) {
        if (c == '\\' || c == '"') asEscaped.push_back('\\');
        asEscaped.push_back(c);
    }
    NSString* scriptSrc = [NSString stringWithFormat:@"do shell script \"%s\" with administrator privileges", asEscaped.c_str()];
    NSAppleScript* script = [[NSAppleScript alloc] initWithSource:scriptSrc];
    NSDictionary* errDict = nil;
    NSAppleEventDescriptor* res = [script executeAndReturnError:&errDict];
    if (!res) {
        if (errOut) {
            NSString* msg = errDict[NSAppleScriptErrorMessage];
            *errOut = msg.length ? msg : [self trEn:@"Administrator authorization canceled or failed." zh:@"管理员授权已取消或失败。"];
        }
        return NO;
    }
    return YES;
}

- (void)showUnlockFailedAlert:(NSString*)reason targetPath:(const std::string&)targetPath pid:(uint32_t)pid isAdminRetry:(BOOL)isAdminRetry {
    NSAlert* alert = [[NSAlert alloc] init];
    alert.alertStyle = NSAlertStyleWarning;
    alert.messageText = [self trEn:@"Unable to Unlock Without Closing App" zh:@"无法在不结束进程的情况下解锁"];
    NSString* hint = [self trEn:@"macOS Hardened Runtime or System Integrity Protection (SIP) blocks remote handle closing (task_for_pid) for this app.\n\nDetail: %@"
                               zh:@"macOS 强化运行时（Hardened Runtime）或系统完整性保护（SIP）限制了对该进程远程关闭句柄（task_for_pid）。\n\n详情：%@"];
    alert.informativeText = [NSString stringWithFormat:hint, reason ?: @""];

    if (!isAdminRetry && ::geteuid() != 0) {
        [alert addButtonWithTitle:[self trEn:@"Authorize & Retry (sudo)" zh:@"管理员授权重试"]];
        [alert addButtonWithTitle:[self trEn:@"Terminate Process" zh:@"结束进程"]];
        [alert addButtonWithTitle:[self trEn:@"Cancel" zh:@"取消"]];
        NSModalResponse resp = [alert runModal];
        if (resp == NSAlertFirstButtonReturn) {
            NSString* authErr = nil;
            if ([self runElevatedCliUnlock:targetPath pid:pid killMode:NO errOut:&authErr]) {
                [self runScanAfterElevatedUnlock:targetPath pid:pid];
            } else if (authErr.length) {
                [self showUnlockFailedAlert:authErr targetPath:targetPath pid:pid isAdminRetry:YES];
            }
        } else if (resp == NSAlertSecondButtonReturn) {
            [self runUnlockWithPid:pid killMode:YES];
        }
    } else {
        [alert addButtonWithTitle:[self trEn:@"Terminate Process" zh:@"结束进程"]];
        [alert addButtonWithTitle:[self trEn:@"OK" zh:@"确定"]];
        NSModalResponse resp = [alert runModal];
        if (resp == NSAlertFirstButtonReturn) {
            [self runUnlockWithPid:pid killMode:YES];
        }
    }
}

- (void)runScanAfterElevatedUnlock:(const std::string&)targetPath pid:(uint32_t)pid {
    if (self.isBusy) return;
    self.isBusy = YES;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        unlocker::ScanOptions sopts;
        sopts.mode = unlocker::UnlockMode::Auto;
        auto recheck = unlocker::Scan(targetPath, sopts);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.isBusy = NO;
            self->_locks = std::move(recheck.discovered_locks);
            if (self->_locks.empty()) {
                [self showStatusPill:[self trEn:@"● Unlocked cleanly (Admin)" zh:@"● 已通过管理员权限成功解除全部占用"] isError:NO];
            } else {
                [self rebuildCards];
                [self showUnlockFailedAlert:[self trEn:@"Target app uses macOS Hardened Runtime; remote handle closing is blocked even as root."
                                                       zh:@"目标应用启用了 macOS Hardened Runtime，即使管理员权限也无法注入关闭句柄。"]
                                 targetPath:targetPath
                                        pid:pid
                               isAdminRetry:YES];
            }
        });
    });
}

- (void)runUnlockWithPid:(uint32_t)pid killMode:(BOOL)killMode {
    if (self.isBusy) return;
    NSString* raw = [self.pathField.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (raw.length == 0) return;

    self.isBusy = YES;
    [self setBtnTitle:self.unlockAllBtn
                 text:[self trEn:@"Unlocking..." zh:@"正在解锁..."]
                color:[NSColor whiteColor]
                 font:[NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold]];

    std::string targetPath(raw.UTF8String);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        unlocker::UnlockOptions opts;
        opts.scan.mode = unlocker::UnlockMode::Auto;
        opts.allow_terminate_process = (killMode == YES);
        if (pid > 0) opts.target_pids.push_back(pid);
        auto rep = unlocker::Unlock(targetPath, opts);
        auto recheck = unlocker::Scan(targetPath, opts.scan);

        std::string firstErr;
        for (const auto& act : rep.actions) {
            if (!act.success && !act.error_message.empty()) {
                firstErr = act.error_message;
                break;
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            self.isBusy = NO;
            [self applyLocalizedText];
            self->_locks = std::move(recheck.discovered_locks);
            if (self->_locks.empty()) {
                NSString* msg = [NSString stringWithFormat:@"● %@ (%llu ms)",
                    [self trEn:@"Unlocked cleanly" zh:@"已成功解除全部占用"],
                    static_cast<unsigned long long>(rep.elapsed_ms)];
                [self showStatusPill:msg isError:NO];
            } else {
                [self rebuildCards];
                NSString* errNs = firstErr.empty()
                    ? [self trEn:@"Process still holds the file." zh:@"进程仍持有该文件占用。"]
                    : [NSString stringWithUTF8String:firstErr.c_str()];
                if (!killMode) {
                    [self showUnlockFailedAlert:errNs targetPath:targetPath pid:pid isAdminRetry:NO];
                } else {
                    NSAlert* a = [[NSAlert alloc] init];
                    a.alertStyle = NSAlertStyleWarning;
                    a.messageText = [self trEn:@"Terminate Failed" zh:@"结束进程失败"];
                    a.informativeText = errNs ?: @"";
                    [a runModal];
                }
            }
        });
    });
}

- (IBAction)onUnlockSingleClicked:(id)sender {
    NSInteger idx = [sender tag];
    if (idx < 0 || static_cast<size_t>(idx) >= _locks.size()) return;
    [self runUnlockWithPid:_locks[static_cast<size_t>(idx)].pid killMode:NO];
}

- (IBAction)onUnlockAllClicked:(id)sender {
    (void)sender;
    [self runUnlockWithPid:0 killMode:NO];
}

- (IBAction)onKillClicked:(id)sender {
    (void)sender;
    [self runUnlockWithPid:0 killMode:YES];
}

- (IBAction)onDeleteClicked:(id)sender {
    (void)sender;
    if (self.isBusy) return;
    NSString* raw = [self.pathField.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (raw.length == 0) return;

    self.isBusy = YES;
    std::string targetPath(raw.UTF8String);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        unlocker::UnlockOptions opts;
        opts.scan.mode = unlocker::UnlockMode::Auto;
        auto op = unlocker::ForceDelete(targetPath, opts);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.isBusy = NO;
            if (op.success) {
                self->_locks.clear();
                [self showStatusPill:[self trEn:@"● Deleted cleanly" zh:@"● 已解除占用并强制删除"] isError:NO];
            } else {
                NSString* err = [NSString stringWithUTF8String:op.error_message.c_str()];
                [self showStatusPill:[NSString stringWithFormat:@"● %@", err ?: @"Delete failed"] isError:YES];
            }
        });
    });
}

- (IBAction)onRenameClicked:(id)sender {
    (void)sender;
    if (self.isBusy) return;
    NSString* raw = [self.pathField.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (raw.length == 0) return;

    NSAlert* alert = [[NSAlert alloc] init];
    alert.messageText = [self trEn:@"Force Rename" zh:@"强制重命名"];
    alert.informativeText = [self trEn:@"Enter new file or folder name:" zh:@"请输入新的文件或文件夹名称："];
    [alert addButtonWithTitle:[self trEn:@"Rename" zh:@"确定"]];
    [alert addButtonWithTitle:[self trEn:@"Cancel" zh:@"取消"]];
    NSTextField* input = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 0, 260, 24)];
    input.stringValue = raw.lastPathComponent ?: @"";
    alert.accessoryView = input;
    if ([alert runModal] != NSAlertFirstButtonReturn) return;

    NSString* newName = [input.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (newName.length == 0) return;

    self.isBusy = YES;
    std::string src(raw.UTF8String);
    std::string dstName(newName.UTF8String);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        unlocker::UnlockOptions opts;
        opts.scan.mode = unlocker::UnlockMode::Auto;
        auto op = unlocker::ForceRename(src, dstName, opts);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.isBusy = NO;
            if (op.success) {
                self->_locks.clear();
                self.pathField.stringValue = [NSString stringWithUTF8String:op.destination_path.c_str()] ?: raw;
                [self showStatusPill:[self trEn:@"● Renamed cleanly" zh:@"● 已解锁并重命名"] isError:NO];
            } else {
                NSString* err = [NSString stringWithUTF8String:op.error_message.c_str()];
                [self showStatusPill:[NSString stringWithFormat:@"● %@", err ?: @"Rename failed"] isError:YES];
            }
        });
    });
}

@end

int main(int argc, const char* argv[]) {
    @autoreleasepool {
        NSApplication* app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];

        UnlockerAppDelegate* delegate = [[UnlockerAppDelegate alloc] init];
        if (argc > 1 && argv[1] && argv[1][0] != '-') {
            delegate.initialPath = [NSString stringWithUTF8String:argv[1]];
        }
        app.delegate = delegate;
        [app run];
    }
    return 0;
}

#endif // __APPLE__
