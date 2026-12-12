package com.project021.demo1.utils;

import java.time.Duration;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javafx.animation.PauseTransition;
import javafx.application.Platform;
import javafx.beans.value.ChangeListener;
import javafx.event.EventHandler;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseEvent;

/**
 * Locks a JavaFX session after a period without mouse or keyboard activity.
 *
 * <p>The manager attaches event filters to a {@link Scene}. Every tracked event
 * restarts a {@link PauseTransition}; when the transition finishes, the manager
 * stops itself and invokes the supplied callback on the JavaFX Application
 * Thread. Callers are responsible for clearing key material and navigating away
 * inside that callback.</p>
 *
 * <p>{@link #start(Node)} defers attachment until the node belongs to a scene,
 * which is required because {@code initSession(...)} runs before FXML views are
 * attached to their stage during navigation.</p>
 */
public final class SessionTimeoutManager {

    private static final Logger logger = LoggerFactory.getLogger(SessionTimeoutManager.class);

    public static final Duration DEFAULT_TIMEOUT = Duration.ofMinutes(5);

    private static final Set<SessionTimeoutManager> ACTIVE = ConcurrentHashMap.newKeySet();

    private final Duration timeout;
    private final Runnable onTimeout;

    private PauseTransition timer;
    private Scene scene;
    private Node attachNode;
    private ChangeListener<Scene> sceneListener;
    private EventHandler<MouseEvent> mouseHandler;
    private EventHandler<KeyEvent> keyHandler;
    private boolean running;
    private int lifecycle;

    public SessionTimeoutManager(Duration timeout, Runnable onTimeout) {
        this.timeout = Objects.requireNonNull(timeout, "Timeout cannot be null");
        this.onTimeout = Objects.requireNonNull(onTimeout, "Timeout callback cannot be null");
        if (timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("Timeout must be positive");
        }
    }

    /**
     * Starts the timer on {@code scene}. Safe to call from any thread: when
     * invoked off the JavaFX Application Thread, attachment is deferred via
     * {@link Platform#runLater} (and cancelled by a subsequent {@link #stop()}).
     */
    public synchronized void start(Scene scene) {
        Objects.requireNonNull(scene, "Scene cannot be null");
        stop();
        if (!Platform.isFxApplicationThread()) {
            int generation = lifecycle;
            safeRunLater(() -> {
                synchronized (SessionTimeoutManager.this) {
                    if (lifecycle == generation) {
                        start(scene);
                    }
                }
            });
            return;
        }
        doStart(scene);
    }

    private void doStart(Scene scene) {
        stop();

        this.scene = scene;
        this.timer = new PauseTransition(
                javafx.util.Duration.millis(Math.max(1L, timeout.toMillis())));
        this.timer.setOnFinished(event -> fireTimeout());

        this.mouseHandler = event -> reset();
        this.keyHandler = event -> reset();
        scene.addEventFilter(MouseEvent.MOUSE_MOVED, mouseHandler);
        scene.addEventFilter(MouseEvent.MOUSE_PRESSED, mouseHandler);
        scene.addEventFilter(KeyEvent.KEY_PRESSED, keyHandler);

        running = true;
        ACTIVE.add(this);
        timer.playFromStart();
    }

    /**
     * Starts when {@code owner} is attached to a scene. If the node already has
     * a scene, the timer starts immediately; otherwise attachment is deferred
     * until the scene property is populated.
     */
    public synchronized void start(Node owner) {
        Objects.requireNonNull(owner, "Owner node cannot be null");
        stop();

        Scene currentScene = owner.getScene();
        if (currentScene != null) {
            start(currentScene);
            return;
        }

        this.attachNode = owner;
        this.sceneListener = (observable, oldScene, newScene) -> {
            if (newScene != null) {
                start(newScene);
            }
        };
        owner.sceneProperty().addListener(sceneListener);
    }

    /**
     * Restarts the countdown after user activity.
     */
    public synchronized void reset() {
        if (!running || timer == null) {
            return;
        }
        if (!Platform.isFxApplicationThread()) {
            safeRunLater(this::reset);
            return;
        }
        timer.playFromStart();
    }

    /**
     * Stops the timer, detaches every listener, and removes this manager from the
     * global shutdown registry. Safe to call multiple times.
     */
    public synchronized void stop() {
        lifecycle++;
        running = false;

        PauseTransition stoppedTimer = timer;
        timer = null;
        if (stoppedTimer != null) {
            try {
                stoppedTimer.stop();
                stoppedTimer.setOnFinished(null);
            } catch (RuntimeException e) {
                safeRunLater(() -> {
                    try {
                        stoppedTimer.stop();
                        stoppedTimer.setOnFinished(null);
                    } catch (RuntimeException ignored) {
                        logger.debug("Unable to stop session timer on FX thread", ignored);
                    }
                });
            }
        }

        Scene stoppedScene = scene;
        EventHandler<MouseEvent> stoppedMouseHandler = mouseHandler;
        EventHandler<KeyEvent> stoppedKeyHandler = keyHandler;
        scene = null;
        mouseHandler = null;
        keyHandler = null;
        if (stoppedScene != null) {
            try {
                detachFilters(stoppedScene, stoppedMouseHandler, stoppedKeyHandler);
            } catch (RuntimeException e) {
                safeRunLater(() -> detachFiltersSilently(
                        stoppedScene, stoppedMouseHandler, stoppedKeyHandler));
            }
        }

        if (attachNode != null && sceneListener != null) {
            attachNode.sceneProperty().removeListener(sceneListener);
        }
        attachNode = null;
        sceneListener = null;

        ACTIVE.remove(this);
    }

    private static void detachFilters(Scene scene, EventHandler<MouseEvent> mouseHandler,
                                      EventHandler<KeyEvent> keyHandler) {
        if (mouseHandler != null) {
            scene.removeEventFilter(MouseEvent.MOUSE_MOVED, mouseHandler);
            scene.removeEventFilter(MouseEvent.MOUSE_PRESSED, mouseHandler);
        }
        if (keyHandler != null) {
            scene.removeEventFilter(KeyEvent.KEY_PRESSED, keyHandler);
        }
    }

    private static void detachFiltersSilently(Scene scene, EventHandler<MouseEvent> mouseHandler,
                                              EventHandler<KeyEvent> keyHandler) {
        try {
            detachFilters(scene, mouseHandler, keyHandler);
        } catch (RuntimeException ignored) {
            logger.debug("Unable to detach session listeners on FX thread", ignored);
        }
    }

    public synchronized boolean isRunning() {
        return running;
    }

    /**
     * Stops every active manager. Called from {@code MainApp#stop()} so no
     * animation or scene listener survives application shutdown.
     */
    public static void stopAll() {
        for (SessionTimeoutManager manager : ACTIVE.toArray(new SessionTimeoutManager[0])) {
            manager.stop();
        }
    }

    private static void safeRunLater(Runnable runnable) {
        try {
            Platform.runLater(runnable);
        } catch (RuntimeException e) {
            logger.debug("Unable to schedule session timeout work on FX thread", e);
        }
    }

    private synchronized void fireTimeout() {
        if (!running) {
            return;
        }
        stop();
        // PauseTransition finishes during animation processing, where
        // Dialog.showAndWait() is illegal; defer the callback to a fresh
        // FX pulse via runLater.
        safeRunLater(() -> {
            try {
                onTimeout.run();
            } catch (RuntimeException e) {
                logger.error("Session timeout callback failed", e);
            }
        });
    }
}
