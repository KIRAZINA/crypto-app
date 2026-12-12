package com.project021.demo1;

import static org.testfx.api.FxAssert.verifyThat;
import static org.testfx.matcher.base.NodeMatchers.isVisible;

import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.testfx.api.FxRobot;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;

import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.utils.ControllerFactory;
import com.project021.demo1.utils.ServiceContainer;
import com.project021.demo1.utils.ViewNavigator;

import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.TextField;
import javafx.stage.Stage;

@ExtendWith(ApplicationExtension.class)
class LoginE2ETest {

    private Database database;
    private String testUsername;
    private final String testPassword = "testpass123";

    @Start
    public void start(Stage stage) throws Exception {
        ServiceContainer.reset();

        database = new Database();
        CryptoService crypto = new CryptoService();
        UserService userService = new UserService(database, crypto);

        ServiceContainer.inject(database, crypto, userService);

        ControllerFactory controllerFactory = new ControllerFactory(
                ServiceContainer.getDatabase(),
                ServiceContainer.getCryptoService(),
                ServiceContainer.getUserService(),
                ServiceContainer.getFileEncryptionService(),
                ServiceContainer.getDatabaseExecutor());
        ViewNavigator navigator = new ViewNavigator(controllerFactory);

        testUsername = "testuser_" + UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        userService.register(testUsername, testPassword);

        Parent root = navigator.load(ViewNavigator.AUTH_VIEW).root();
        stage.setScene(new Scene(root));
        stage.show();
    }

    @AfterEach
    void tearDown() {
        if (database != null) {
            database.close();
        }
        ServiceContainer.reset();
    }

    @Test
    void testLoginSuccess(FxRobot robot) {
        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText(testUsername);
            robot.lookup("#passwordField").queryAs(TextField.class).setText(testPassword);
            robot.lookup("#loginButton").queryAs(Button.class).fire();
        });

        verifyThat("#logoutButton", isVisible());
    }
}
