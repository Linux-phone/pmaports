// SPDX-License-Identifier: GPL-2.0-or-later
//
// Lights an optical in-display fingerprint sensor while fprintd waits for a
// finger: a pure green spot over the sensor, shown above the lock screen too.
// While the finger rests on it the panel goes to full brightness, which an
// OLED can only do as a whole, so the rest of the screen is dimmed by as much
// and only the spot looks brighter.
//
// The sensor's place comes from the kernel (goodix_fp_spi's touch_area, in
// touchscreen coordinates); fprintd says when to light it (its device's
// finger-needed and finger-present properties).

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusReply>
#include <QDBusVariant>
#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QPainter>
#include <QRasterWindow>
#include <QScreen>
#include <QTimer>
#include <QWaylandClientExtensionTemplate>
#include <qpa/qplatformwindow_p.h>

#include <LayerShellQt/Window>

#include "qwayland-kde-lockscreen-overlay-v1.h"

static const QString TOUCH_AREA = QStringLiteral("/sys/class/misc/goodix_fp/device/touch_area");
static const QString FPRINT_DEVICE = QStringLiteral("net.reactivated.Fprint.Device");
static const QString BRIGHTNESS = QStringLiteral("org.kde.ScreenBrightness");
static const QString DISPLAY = QStringLiteral("org.kde.ScreenBrightness.Display");
static constexpr uint SUPPRESS_INDICATOR = 0x1;
static constexpr int FOLLOW_INTERVAL = 16; // ms, about one frame
static constexpr int SETTLE_TICKS = 60; // how long a brightness change may take to land

class LockscreenOverlay : public QWaylandClientExtensionTemplate<LockscreenOverlay>, public QtWayland::kde_lockscreen_overlay_v1
{
public:
    LockscreenOverlay()
        : QWaylandClientExtensionTemplate<LockscreenOverlay>(1)
    {
        initialize();
    }
};

class Spot : public QRasterWindow
{
    Q_OBJECT

public:
    Spot(const QRect &area, const QSize &screen, const QString &backlight)
        : m_area(area)
        , m_backlight(backlight)
    {
        m_follow.setInterval(FOLLOW_INTERVAL);
        connect(&m_follow, &QTimer::timeout, this, &Spot::follow);
        setFlag(Qt::WindowTransparentForInput); // touches go to whatever is below
        QSurfaceFormat format;
        format.setAlphaBufferSize(8); // without it the buffer is opaque, black where nothing is drawn
        setFormat(format);
        resize(screen);

        // The whole screen, to dim it around the spot
        auto layer = LayerShellQt::Window::get(this);
        layer->setLayer(LayerShellQt::Window::LayerOverlay);
        layer->setAnchors(LayerShellQt::Window::Anchors(LayerShellQt::Window::AnchorTop | LayerShellQt::Window::AnchorBottom
                                                        | LayerShellQt::Window::AnchorLeft | LayerShellQt::Window::AnchorRight));
        layer->setExclusiveZone(-1);
        layer->setKeyboardInteractivity(LayerShellQt::Window::KeyboardInteractivityNone);
        layer->setScope(QStringLiteral("fingerprint-spot"));

        // The lock screen hides every surface not allowed above it, and a
        // surface can only be allowed before it is mapped: each time it's shown
        create();
        if (auto wl = nativeInterface<QNativeInterface::Private::QWaylandWindow>()) {
            connect(wl, &QNativeInterface::Private::QWaylandWindow::surfaceRoleCreated, this, [this, wl] {
                if (!m_overlay.isActive()) {
                    qWarning("kde_lockscreen_overlay_v1 unavailable: the spot won't show above the lock screen");
                    return;
                }
                m_overlay.allow(wl->surface());
                qInfo("allowed above the lock screen");
            });
        } else {
            qWarning("no Wayland window: the spot won't show above the lock screen");
        }

        QDBusConnection::systemBus().connect(QString(), QString(), QStringLiteral("org.freedesktop.DBus.Properties"),
                                             QStringLiteral("PropertiesChanged"), this,
                                             SLOT(propertiesChanged(QString, QVariantMap, QStringList)));
    }

private Q_SLOTS:
    void propertiesChanged(const QString &interface, const QVariantMap &changed, const QStringList &)
    {
        if (interface != FPRINT_DEVICE)
            return;
        m_needed = changed.value(QStringLiteral("finger-needed"), m_needed).toBool();
        m_present = changed.value(QStringLiteral("finger-present"), m_present).toBool();
        qInfo("finger needed %d, present %d", m_needed, m_present);
        if (m_needed || m_present)
            show();
        setFullBrightness(m_present);
        if (!m_needed && !m_present && !m_follow.isActive())
            hide();
    }

private:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.setCompositionMode(QPainter::CompositionMode_Source);
        p.fillRect(QRect(QPoint(), size()), QColor(0, 0, 0, qRound(m_dim * 255)));
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(0, 255, 0)); // the anti-spoof check rejects white light
        p.drawEllipse(m_area);
    }

    // Asks PowerDevil for full brightness, or for the one from before, and
    // lets the veil follow the panel's real brightness meanwhile
    void setFullBrightness(bool on)
    {
        if (on == m_raised)
            return;
        const QString display = internalDisplay();
        if (display.isEmpty())
            return;
        const QString path = QStringLiteral("/org/kde/ScreenBrightness/") + display;
        int target = m_restore;
        if (on) {
            m_restore = property(path, QStringLiteral("Brightness"));
            target = property(path, QStringLiteral("MaxBrightness"));
            m_base = backlight();
            if (m_restore < 0 || target <= 0 || m_base <= 0)
                return; // nothing to compensate with: don't raise it
        }
        m_raised = on;
        auto msg = QDBusMessage::createMethodCall(BRIGHTNESS, path, DISPLAY, QStringLiteral("SetBrightness"));
        msg << target << SUPPRESS_INDICATOR;
        QDBusConnection::sessionBus().asyncCall(msg);
        m_ticks = 0;
        m_follow.start();
    }

    // PowerDevil moves the brightness in steps: dim the veil by as much as
    // each step has raised the panel, so that only the spot gets brighter
    void follow()
    {
        const int now = backlight();
        // shortcut: takes the panel's light as linear in the backlight level;
        // use the panel's real curve if the dimmed screen still visibly changes
        const qreal dim = now > m_base ? 1.0 - qreal(m_base) / now : 0;
        if (!qFuzzyCompare(1 + dim, 1 + m_dim)) {
            m_dim = dim;
            update();
        }
        if (!m_raised && (now <= m_base || ++m_ticks > SETTLE_TICKS)) {
            m_follow.stop();
            m_dim = 0;
            update();
            if (!m_needed && !m_present)
                hide();
        }
    }

    // The panel's brightness as the kernel has it, while PowerDevil moves it
    int backlight() const
    {
        QFile file(m_backlight + QStringLiteral("/actual_brightness"));
        return file.open(QIODevice::ReadOnly) ? file.readAll().trimmed().toInt() : -1;
    }

    static int property(const QString &path, const QString &name)
    {
        auto msg = QDBusMessage::createMethodCall(BRIGHTNESS, path, QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("Get"));
        msg << DISPLAY << name;
        QDBusReply<QDBusVariant> reply = QDBusConnection::sessionBus().call(msg);
        return reply.isValid() ? reply.value().variant().toInt() : -1;
    }

    static QString internalDisplay()
    {
        auto msg = QDBusMessage::createMethodCall(BRIGHTNESS, QStringLiteral("/org/kde/ScreenBrightness"),
                                                  QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("Get"));
        msg << BRIGHTNESS << QStringLiteral("DisplaysDBusNames");
        QDBusReply<QDBusVariant> reply = QDBusConnection::sessionBus().call(msg);
        const QStringList names = reply.isValid() ? reply.value().variant().toStringList() : QStringList();
        for (const QString &name : names) {
            if (property(QStringLiteral("/org/kde/ScreenBrightness/") + name, QStringLiteral("IsInternal")) == 1)
                return name;
        }
        return names.value(0);
    }

    LockscreenOverlay m_overlay;
    const QRect m_area; // the spot, in this window's coordinates
    const QString m_backlight; // its sysfs directory
    QTimer m_follow; // runs while the brightness moves, or stays raised
    qreal m_dim = 0; // opacity of the veil around the spot
    bool m_needed = false;
    bool m_present = false;
    bool m_raised = false;
    int m_restore = -1; // PowerDevil's brightness from before
    int m_base = -1; // the backlight level from before
    int m_ticks = 0; // since the brightness was asked back down
};

// The width of the first connected panel's mode, in pixels: the touchscreen's units
static int panelPixelWidth()
{
    const QDir drm(QStringLiteral("/sys/class/drm"));
    for (const QString &connector : drm.entryList({QStringLiteral("card*-*")}, QDir::Dirs)) {
        QFile modes(drm.filePath(connector + QStringLiteral("/modes")));
        if (modes.open(QIODevice::ReadOnly)) {
            const QByteArray mode = modes.readLine().trimmed(); // e.g. 1080x2340
            if (const int width = mode.split('x').value(0).toInt(); width > 0)
                return width;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    QGuiApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false);

    QFile file(TOUCH_AREA);
    if (!file.open(QIODevice::ReadOnly)) {
        qWarning("No fingerprint sensor area in %s", qPrintable(TOUCH_AREA));
        return 0; // not a phone with this sensor: nothing to do
    }
    const QList<QByteArray> v = file.readAll().simplified().split(' ');
    if (v.size() != 4) {
        qWarning("Unexpected %s", qPrintable(TOUCH_AREA));
        return 1;
    }

    // shortcut: assumes touchscreen coordinates are the panel's pixels and
    // the screen is in its native (portrait) orientation, true of the
    // OnePlus 6T's lock screen; map through the touchscreen's range and the
    // output transform if another device needs it
    QScreen *screen = app.primaryScreen();
    const int panelWidth = panelPixelWidth();
    const qreal scale = panelWidth > 0 ? qreal(screen->geometry().width()) / panelWidth : 1 / screen->devicePixelRatio();
    const QRect area(qRound(v[0].toInt() * scale), qRound(v[1].toInt() * scale),
                     qRound(v[2].toInt() * scale), qRound(v[3].toInt() * scale));
    qInfo("sensor %s, panel width %d px, screen %dx%d, scale %.4f (Qt's device pixel ratio %.4f), spot at %d,%d %dx%d",
          file.fileName().toUtf8().constData(), panelWidth, screen->geometry().width(), screen->geometry().height(), scale,
          screen->devicePixelRatio(), area.x(), area.y(), area.width(), area.height());

    // shortcut: the first backlight, which on a phone is the panel's
    const QDir backlights(QStringLiteral("/sys/class/backlight"));
    const QString backlight = backlights.filePath(backlights.entryList(QDir::Dirs | QDir::NoDotAndDotDot).value(0));
    qInfo("backlight %s", qPrintable(backlight));

    Spot spot(area, screen->geometry().size(), backlight);
    return app.exec();
}

#include "main.moc"
