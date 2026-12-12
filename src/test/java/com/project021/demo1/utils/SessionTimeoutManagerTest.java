package com.project021.demo1.utils;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;
import org.testfx.util.WaitForAsyncUtils;

import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

@org.junit.jupiter.api.extension.ExtendWith(ApplicationExtension.class)
class SessionTimeoutManagerTest {

    private Stage stage;

    @Start
    public void start(Stage stage) {
        this.stage = stage;
        Parent root = new VBox(new Button("Idle Target"));
        stage.setScene(new Scene(root));
        stage.show();
    }

    @BeforeEach
    void resetStageScene() {
        WaitForAsyncUtils.waitForAsyncFx(1000, () -> {
            if (stage.getScene() == null) {
                stage.setScene(new Scene(new VBox(new Button("Idle Target"))));
            }
        });
    }

    @AfterEach
    void tearDown() {
        SessionTimeoutManager.stopAll();
    }

    @Test
    void defaultTimeoutIsFiveMinutes() {
        assertEquals(Duration.ofMinutes(5), SessionTimeoutManager.DEFAULT_TIMEOUT);
    }

    @Test
    void constructorRejectsZeroAndNegativeTimeouts() {
        assertThrows(IllegalArgumentException.class,
                () -> new SessionTimeoutManager(Duration.ZERO, () -> { }));
        assertThrows(IllegalArgumentException.class,
                () -> new SessionTimeoutManager(Duration.ofMillis(-1), () -> { }));
    }

    @Test
    void firesCallbackAfterIdleTimeout() throws Exception {
        CountDownLatch fired = new CountDownLatch(1);
        AtomicInteger invocations = new AtomicInteger();
        SessionTimeoutManager manager = new SessionTimeoutManager(Duration.ofMillis(150), () -> {
            invocations.incrementAndGet();
            fired.countDown();
        });

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> manager.start(stage.getScene()));

        assertTrue(manager.isRunning());
        assertTrue(fired.await(3, TimeUnit.SECONDS), "inactivity callback must fire");
        assertEquals(1, invocations.get());
        WaitForAsyncUtils.waitForAsyncFx(1000, () -> assertFalse(manager.isRunning()));
    }

    @Test
    void doesNotFireAfterStop() throws Exception {
        AtomicInteger invocations = new AtomicInteger();
        CountDownLatch fired = new CountDownLatch(1);
        SessionTimeoutManager manager = new SessionTimeoutManager(Duration.ofMillis(150), () -> {
            invocations.incrementAndGet();
            fired.countDown();
        });

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> manager.start(stage.getScene()));
        WaitForAsyncUtils.waitForAsyncFx(1000, manager::stop);

        assertFalse(fired.await(600, TimeUnit.MILLISECONDS), "stopped manager must not fire");
        assertEquals(0, invocations.get());
        assertFalse(manager.isRunning());
    }

    @Test
    void resetDelaysCallback() throws Exception {
        CountDownLatch fired = new CountDownLatch(1);
        SessionTimeoutManager manager = new SessionTimeoutManager(Duration.ofMillis(300), fired::countDown);

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> manager.start(stage.getScene()));
        Thread.sleep(180);
        WaitForAsyncUtils.waitForAsyncFx(1000, manager::reset);
        Thread.sleep(180);

        assertEquals(1, fired.getCount(), "reset must postpone the inactivity callback");
        assertTrue(fired.await(3, TimeUnit.SECONDS));
    }

    @Test
    void mouseActivityResetsTimer() throws Exception {
        CountDownLatch fired = new CountDownLatch(1);
        SessionTimeoutManager manager = new SessionTimeoutManager(Duration.ofMillis(400), fired::countDown);

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> manager.start(stage.getScene()));
        Thread.sleep(150);
        WaitForAsyncUtils.waitForAsyncFx(1000, () -> stage.getScene().getRoot().fireEvent(
                new javafx.scene.input.MouseEvent(javafx.scene.input.MouseEvent.MOUSE_MOVED,
                        5, 5, 5, 5, javafx.scene.input.MouseButton.NONE, 0,
                        false, false, false, false, false, false, false, false, false, false, null)));
        Thread.sleep(300);

        assertEquals(1, fired.getCount(), "mouse movement must postpone the inactivity callback");
        assertTrue(fired.await(3, TimeUnit.SECONDS));
    }

    @Test
    void keyActivityResetsTimer() throws Exception {
        CountDownLatch fired = new CountDownLatch(1);
        SessionTimeoutManager manager = new SessionTimeoutManager(Duration.ofMillis(400), fired::countDown);

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> manager.start(stage.getScene()));
        Thread.sleep(150);
        WaitForAsyncUtils.waitForAsyncFx(1000, () -> stage.getScene().getRoot().fireEvent(
                new javafx.scene.input.KeyEvent(javafx.scene.input.KeyEvent.KEY_PRESSED,
                        "a", "A", javafx.scene.input.KeyCode.A, false, false, false, false)));
        Thread.sleep(300);

        assertEquals(1, fired.getCount(), "key presses must postpone the inactivity callback");
        assertTrue(fired.await(3, TimeUnit.SECONDS));
    }

    @Test
    void startOnNodeWithoutSceneDefersUntilAttached() throws Exception {
        CountDownLatch fired = new CountDownLatch(1);
        Button detached = new Button("Detached");
        SessionTimeoutManager manager = new SessionTimeoutManager(Duration.ofMillis(150), fired::countDown);

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> manager.start(detached));
        assertFalse(fired.await(300, TimeUnit.MILLISECONDS),
                "manager must not fire before the owner node enters a scene");

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> stage.getScene().setRoot(detached));
        assertTrue(fired.await(3, TimeUnit.SECONDS), "manager must fire once attached and idle");
    }

    @Test
    void stopAllPreventsPendingCallbacks() throws Exception {
        AtomicInteger invocations = new AtomicInteger();
        SessionTimeoutManager manager = new SessionTimeoutManager(Duration.ofMillis(150),
                invocations::incrementAndGet);

        WaitForAsyncUtils.waitForAsyncFx(1000, () -> manager.start(stage.getScene()));
        SessionTimeoutManager.stopAll();
        Thread.sleep(500);

        assertEquals(0, invocations.get());
        assertFalse(manager.isRunning());
    }
}
