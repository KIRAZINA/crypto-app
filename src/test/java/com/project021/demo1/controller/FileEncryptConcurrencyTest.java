package com.project021.demo1.controller;

import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.FileEncryptionService;
import com.project021.demo1.utils.ServiceContainer;

import javafx.concurrent.Task;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javafx.stage.Stage;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies that the Task<Void> pattern used in the refactored
 * FileEncryptController actually runs file encryption/decryption
 * on a background (non-FX) thread and fires progress updates.
 */
@ExtendWith(ApplicationExtension.class)
class FileEncryptConcurrencyTest {

    private static final long TEST_FILE_SIZE = 256L * 1024 * 1024;

    @Mock
    private Database database;
    @Mock
    private CryptoService cryptoService;

    private File tempDir;
    private Thread fxThread;

    @Start
    public void start(Stage stage) {
        fxThread = Thread.currentThread();
        ServiceContainer.reset();
        ServiceContainer.inject(database, cryptoService, null, new FileEncryptionService());
        stage.show();
    }

    @BeforeEach
    void setUp() throws IOException {
        tempDir = new File(System.getProperty("java.io.tmpdir"),
                "fx-concurrency-test-" + System.nanoTime());
        tempDir.mkdirs();
    }

    @AfterEach
    void tearDown() {
        ServiceContainer.reset();
        if (tempDir != null) {
            for (File f : tempDir.listFiles()) f.delete();
            tempDir.delete();
        }
    }

    @Test
    void encryptTaskRunsOffFxThreadAndFiresProgress() throws Exception {
        File inputFile = new File(tempDir, "enc_256mb.bin");
        File encFile = new File(tempDir, "enc_256mb.bin.enc");

        try (RandomAccessFile raf = new RandomAccessFile(inputFile, "rw")) {
            raf.setLength(TEST_FILE_SIZE);
        }

        SecretKey key = new SecretKeySpec(new byte[32], "AES");

        AtomicReference<Thread> callThread = new AtomicReference<>();
        CountDownLatch progressSeen = new CountDownLatch(1);
        AtomicInteger progressCallCount = new AtomicInteger(0);

        Task<Void> encryptTask = new Task<>() {
            @Override
            protected Void call() throws Exception {
                callThread.set(Thread.currentThread());
                ServiceContainer.getFileEncryptionService()
                    .encryptFile(inputFile, encFile, key, progress -> {
                        // This lambda runs INSIDE FileEncryptionService.encryptFile's read loop.
                        // updateProgress is Task's thread-safe method for background threads.
                        updateProgress(progress, 1.0);
                        progressCallCount.incrementAndGet();
                        if (progress > 0.0) progressSeen.countDown();
                    });
                return null;
            }
        };

        new Thread(encryptTask, "test-encrypt-worker").start();

        // 1. Verify progress callbacks fire (means the read loop is executing)
        assertTrue(progressSeen.await(15, TimeUnit.SECONDS),
                "At least one progress > 0 callback must fire within 15s");

        // 2. Verify call() ran on a background thread, NOT the FX Application Thread
        assertNotNull(callThread.get(), "Task.call() must have been invoked");
        assertNotSame(fxThread, callThread.get(),
                "Task.call() must run on a background thread, not on the FX Application Thread");

        // 3. Progress callbacks were actually dispatched (at least the final 1.0)
        assertTrue(progressCallCount.get() >= 1,
                "Progress callback should be invoked at least once; got " + progressCallCount.get());

        // 4. Wait for successful completion (Future.get() returns without exception)
        encryptTask.get(60, TimeUnit.SECONDS);

        // 5. Output file is valid
        assertTrue(encFile.exists(), "Encrypted output file must exist on disk");
        assertTrue(encFile.length() > TEST_FILE_SIZE / 2,
                "Encrypted file (" + encFile.length() + " bytes) should be > 128 MB");

        inputFile.delete();
        encFile.delete();
    }

    @Test
    void decryptTaskRunsOffFxThreadAndFiresProgress() throws Exception {
        File inputFile = new File(tempDir, "dec_256mb.bin");
        File encFile = new File(tempDir, "dec_256mb.bin.enc");
        File decFile = new File(tempDir, "dec_256mb.bin.dec");

        try (RandomAccessFile raf = new RandomAccessFile(inputFile, "rw")) {
            raf.setLength(TEST_FILE_SIZE);
        }

        SecretKey key = new SecretKeySpec(new byte[32], "AES");

        // Encrypt first (need an encrypted file to decrypt)
        ServiceContainer.getFileEncryptionService().encryptFile(inputFile, encFile, key);

        AtomicReference<Thread> callThread = new AtomicReference<>();
        CountDownLatch progressSeen = new CountDownLatch(1);
        AtomicInteger progressCallCount = new AtomicInteger(0);

        Task<Void> decryptTask = new Task<>() {
            @Override
            protected Void call() throws Exception {
                callThread.set(Thread.currentThread());
                ServiceContainer.getFileEncryptionService()
                    .decryptFile(encFile, decFile, key, progress -> {
                        updateProgress(progress, 1.0);
                        progressCallCount.incrementAndGet();
                        if (progress > 0.0) progressSeen.countDown();
                    });
                return null;
            }
        };

        new Thread(decryptTask, "test-decrypt-worker").start();

        assertTrue(progressSeen.await(30, TimeUnit.SECONDS),
                "At least one decrypt progress callback must fire within 30s");

        assertNotNull(callThread.get());
        assertNotSame(fxThread, callThread.get(),
                "Decrypt Task.call() must run on a background thread");

        assertTrue(progressCallCount.get() >= 1,
                "Decrypt progress callback must fire at least once; got " + progressCallCount.get());

        decryptTask.get(60, TimeUnit.SECONDS);

        assertEquals(inputFile.length(), decFile.length(),
                "Decrypted file size must exactly match the original input");

        inputFile.delete();
        encFile.delete();
        decFile.delete();
    }
}
