#import <AppKit/AppKit.h>
#import <Security/Authorization.h>
#include <unistd.h>
#include <cmath>

enum class Link { Idle, Connecting, Online, Disconnecting, Failed };

static NSImage *tunnel(Link state, int frame) {
    NSImage *icon = [NSImage imageWithSize:NSMakeSize(18,18) flipped:NO drawingHandler:^BOOL(NSRect) {
        [NSColor.blackColor set];
        bool online = state == Link::Online;
        bool failed = state == Link::Failed;
        NSBezierPath *path = [NSBezierPath bezierPath];
        path.lineWidth = online ? 2.6 : 1.5;
        path.lineCapStyle = NSLineCapStyleRound;
        [path moveToPoint:NSMakePoint(3.5,12.5)];
        [path lineToPoint:NSMakePoint(3.5,7.5)];
        NSPoint center = NSMakePoint(9,7.5);
        [path appendBezierPathWithArcWithCenter:center radius:5.5 startAngle:180 endAngle:failed ? 246 : 360];
        if (failed) {
            [path moveToPoint:NSMakePoint(9+5.5*cos(294*M_PI/180),7.5+5.5*sin(294*M_PI/180))];
            [path appendBezierPathWithArcWithCenter:center radius:5.5 startAngle:294 endAngle:360];
        }
        [path lineToPoint:NSMakePoint(14.5,12.5)];
        [path stroke];
        for (int i=0; i<2; ++i) {
            NSBezierPath *node = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(1.5+11*i,12,4,4)];
            node.lineWidth = 1.35;
            [node stroke];
            if (online) [node fill];
        }
        if (state == Link::Connecting || state == Link::Disconnecting) {
            // Constant speed along the two straight segments and the semicircle.
            double length = 13 + 5.5*M_PI;
            double d = length * (state == Link::Connecting ? frame : 17-frame) / 17.;
            double angle = M_PI + (d-6.5)/5.5;
            NSPoint p = d < 6.5 ? NSMakePoint(3.5,14-d) : d > length-6.5 ?
                NSMakePoint(14.5,14-length+d) : NSMakePoint(9+5.5*cos(angle),7.5+5.5*sin(angle));
            [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(p.x-2.1,p.y-2.1,4.2,4.2)] fill];
        }
        return YES;
    }];
    [icon setTemplate:YES];
    return icon;
}

static NSAlert *dialog(NSString *title, NSString *text) {
    [NSApp activateIgnoringOtherApps:YES];
    NSAlert *a = [NSAlert new];
    a.messageText = title;
    a.informativeText = text;
    return a;
}

static bool valid(NSString *s) {
    return s.length && [s rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location == NSNotFound;
}

@interface Tray : NSObject <NSApplicationDelegate, NSMenuDelegate> {
    NSStatusItem *item;
    NSMutableArray<NSDictionary *> *profiles;
    NSDictionary *active;
    NSDate *since;
    NSMutableString *journal;
    FILE *channel;
    BOOL stopping, quitting, failed;
    NSTimer *animation;
    int frame;
}
@end

@implementation Tray
- (void)applicationDidFinishLaunching:(NSNotification *)note {
    profiles = [[NSUserDefaults.standardUserDefaults arrayForKey:@"profiles"] mutableCopy] ?: [NSMutableArray array];
    journal = [NSMutableString string];
    item = [NSStatusBar.systemStatusBar statusItemWithLength:NSSquareStatusItemLength];
    item.menu = [NSMenu new];
    item.menu.delegate = self;
    [self update];
    if (!profiles.count) [self edit:nil];
}

- (void)animate:(NSTimer *)timer {
    frame = (frame+1)%18;
    item.button.image = tunnel(stopping ? Link::Disconnecting : Link::Connecting, frame);
}

- (void)update {
    [animation invalidate];
    animation = nil;
    frame = 0;
    Link state = stopping ? Link::Disconnecting : since ? Link::Online : active ? Link::Connecting : failed ? Link::Failed : Link::Idle;
    item.button.image = tunnel(state, 0);
    if (state == Link::Connecting || state == Link::Disconnecting) {
        animation = [NSTimer timerWithTimeInterval:1./18 target:self selector:@selector(animate:) userInfo:nil repeats:YES];
        [NSRunLoop.mainRunLoop addTimer:animation forMode:NSRunLoopCommonModes];
    }
    NSString *status = stopping ? @"Отключение…" : since ? @"Подключено" : active ? @"Подключение…" : failed ? @"Ошибка соединения" : @"Не подключено";
    item.button.toolTip = [NSString stringWithFormat:@"%@ · %@", active[@"name"] ?: @"UPPTP", status];
    item.button.accessibilityLabel = item.button.toolTip;
}

- (void)menuNeedsUpdate:(NSMenu *)m {
    [m removeAllItems];
    NSString *status = stopping ? @"Отключение…" : active ? @"Подключение…" : failed ? @"Ошибка соединения" : @"Не подключено";
    if (since && !stopping) {
        int t = (int)-since.timeIntervalSinceNow;
        status = [NSString stringWithFormat:@"Подключено · %02d:%02d:%02d",t/3600,t/60%60,t%60];
    }
    [m addItemWithTitle:status action:nil keyEquivalent:@""];
    [m addItem:NSMenuItem.separatorItem];
    NSMenu *settings = [NSMenu new];
    for (NSDictionary *p in profiles) {
        BOOL selected = p == active;
        BOOL enabled = !active || (selected && channel && !stopping);
        NSMenuItem *row = [m addItemWithTitle:p[@"name"] action:enabled ? @selector(toggle:) : nil keyEquivalent:@""];
        row.target = self;
        row.representedObject = p;
        row.state = selected ? NSControlStateValueOn : NSControlStateValueOff;
        row.toolTip = selected ? @"Отключить" : @"Подключить";
        NSMenuItem *edit = [settings addItemWithTitle:p[@"name"] action:selected ? nil : @selector(edit:) keyEquivalent:@""];
        edit.target = self;
        edit.representedObject = p;
    }
    [m addItem:NSMenuItem.separatorItem];
    [m addItemWithTitle:@"Добавить подключение…" action:@selector(edit:) keyEquivalent:@"n"].target = self;
    if (profiles.count) [m addItemWithTitle:@"Настройки профилей" action:nil keyEquivalent:@""].submenu = settings;
    [m addItemWithTitle:@"Журнал…" action:@selector(log:) keyEquivalent:@""].target = self;
    [m addItem:NSMenuItem.separatorItem];
    [m addItemWithTitle:@"Завершить UPPTP" action:@selector(terminate:) keyEquivalent:@"q"];
}

- (void)edit:(NSMenuItem *)sender {
    NSDictionary *p = sender.representedObject;
    NSAlert *a = dialog(p ? @"Настройки подключения" : @"Новое подключение", @"Название, сервер и почта. Пароль запрашивается при каждом подключении.");
    NSTextField *name = [NSTextField textFieldWithString:p[@"name"] ?: @""];
    NSTextField *host = [NSTextField textFieldWithString:p[@"host"] ?: @""];
    NSTextField *user = [NSTextField textFieldWithString:p[@"user"] ?: @""];
    name.placeholderString = @"Название";
    host.placeholderString = @"Сервер VPN";
    user.placeholderString = @"Электронная почта";
    NSButton *route = [NSButton checkboxWithTitle:@"Основной маршрут через VPN" target:nil action:nil];
    NSButton *dns = [NSButton checkboxWithTitle:@"Использовать DNS сервера VPN" target:nil action:nil];
    route.state = !p || [p[@"route"] boolValue];
    dns.state = !p || [p[@"dns"] boolValue];
    NSStackView *stack = [NSStackView stackViewWithViews:@[name,host,user,route,dns]];
    stack.orientation = NSUserInterfaceLayoutOrientationVertical;
    stack.alignment = NSLayoutAttributeLeading;
    for (NSTextField *field in @[name,host,user]) [field.widthAnchor constraintEqualToConstant:310].active = YES;
    stack.frame = NSMakeRect(0,0,310,150);
    a.accessoryView = stack;
    a.window.initialFirstResponder = name;
    [a addButtonWithTitle:@"Сохранить"];
    [a addButtonWithTitle:@"Отмена"].keyEquivalent = @"\033";
    if (p) [a addButtonWithTitle:@"Удалить"];
    for (;;) {
        NSInteger result = [a runModal];
        if (result == NSAlertThirdButtonReturn) { [profiles removeObjectIdenticalTo:p]; break; }
        if (result != NSAlertFirstButtonReturn) return;
        for (NSTextField *f in @[name,host,user]) f.stringValue = [f.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (!valid(name.stringValue) || !valid(host.stringValue) || !valid(user.stringValue)) {
            a.informativeText = @"Заполните все три поля без переносов строк.";
            continue;
        }
        NSDictionary *entry = @{@"name":name.stringValue,@"host":host.stringValue,@"user":user.stringValue,
                                @"route":@(route.state),@"dns":@(dns.state)};
        if (p) profiles[[profiles indexOfObjectIdenticalTo:p]] = entry;
        else [profiles addObject:entry];
        break;
    }
    [NSUserDefaults.standardUserDefaults setObject:profiles forKey:@"profiles"];
}

- (void)log:(id)sender {
    NSAlert *a = dialog(@"Последнее подключение", @"");
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,480,280)];
    scroll.hasVerticalScroller = YES;
    NSTextView *view = [[NSTextView alloc] initWithFrame:scroll.bounds];
    view.editable = NO;
    view.string = journal.length ? journal : @"Журнал пуст";
    scroll.documentView = view;
    a.accessoryView = scroll;
    [a runModal];
}

- (void)stop {
    stopping = YES;
    [self update];
    if (channel) { fputs("stop\n", channel); fflush(channel); }
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)app {
    if (!active) return NSTerminateNow;
    quitting = YES;
    [self stop];
    return NSTerminateLater;
}

- (void)toggle:(NSMenuItem *)sender {
    if (active) { [self stop]; return; }
    NSDictionary *p = sender.representedObject;
    NSAlert *a = dialog(p[@"name"], p[@"user"]);
    NSSecureTextField *field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0,0,300,24)];
    field.placeholderString = @"Пароль VPN";
    a.accessoryView = field;
    a.window.initialFirstResponder = field;
    [a addButtonWithTitle:@"Подключиться"];
    [a addButtonWithTitle:@"Отмена"].keyEquivalent = @"\033";
    if ([a runModal] != NSAlertFirstButtonReturn) return;
    if (!valid(field.stringValue) || [field.stringValue lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > 255) {
        [dialog(@"Проверьте пароль", @"Нужно от 1 до 255 байт без управляющих символов.") runModal];
        return;
    }
    NSString *path = [NSBundle.mainBundle pathForAuxiliaryExecutable:@"pptp_client"];
    if (!path || access("/usr/sbin/pppd", X_OK)) {
        [dialog(@"Не найден pptp_client или /usr/sbin/pppd", @"") runModal];
        return;
    }
    AuthorizationRef auth = nullptr;
    OSStatus rc = AuthorizationCreate(nullptr, nullptr, 0, &auth);
    char mode[] = "--menu";
    char *args[] = {mode, nullptr};
    FILE *pipe = nullptr;
    // One session per authorization; no installed daemon on Monterey.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if (!rc) rc = AuthorizationExecuteWithPrivileges(auth, path.fileSystemRepresentation, 0, args, &pipe);
#pragma clang diagnostic pop
    if (auth) AuthorizationFree(auth, 0);
    if (rc || !pipe) {
        if (rc != errAuthorizationCanceled) [dialog(@"Нет прав для запуска VPN", [NSString stringWithFormat:@"Код: %d", (int)rc]) runModal];
        return;
    }
    active = p;
    failed = NO;
    channel = pipe;
    [journal setString:@""];
    [self update];
    fprintf(pipe, "%s\n%s\n%d%d\n%s\n", [p[@"host"] UTF8String], [p[@"user"] UTF8String],
            [p[@"route"] boolValue], [p[@"dns"] boolValue], field.stringValue.UTF8String);
    fflush(pipe);
    field.stringValue = @"";
    int fd = fileno(pipe);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0), ^{
        char buffer[2048];
        for (;;) {
            ssize_t n = read(fd, buffer, sizeof(buffer));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            NSString *chunk = [[NSString alloc] initWithBytes:buffer length:n encoding:NSUTF8StringEncoding];
            if (!chunk) continue;
            dispatch_async(dispatch_get_main_queue(), ^{
                [self->journal appendString:chunk];
                if (self->journal.length > 32768) [self->journal deleteCharactersInRange:NSMakeRange(0,16384)];
                if (!self->since && [self->journal containsString:@"local  IP address "]) {
                    self->since = NSDate.date;
                    [self update];
                }
            });
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            fclose(self->channel);
            self->channel = nullptr;
            self->active = nil;
            self->since = nil;
            BOOL unexpected = !self->stopping;
            self->failed = unexpected;
            self->stopping = NO;
            [self update];
            if (self->quitting) [NSApp replyToApplicationShouldTerminate:YES];
            else if (unexpected) [dialog(@"Соединение VPN прервано", @"Подробности в меню «Журнал».") runModal];
        });
    });
}
@end

int main() {
    @autoreleasepool {
        signal(SIGPIPE, SIG_IGN);
        NSApplication *app = NSApplication.sharedApplication;
        __attribute__((objc_precise_lifetime)) Tray *delegate = [Tray new];
        app.delegate = delegate;
        [app run];
        app.delegate = nil;
    }
}
