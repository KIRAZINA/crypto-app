package com.project021.demo1;

import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.utils.ServiceContainer;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import javafx.scene.control.Button;
import javafx.scene.control.TextField;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.testfx.api.FxRobot;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;

import java.io.File;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.testfx.api.FxAssert.verifyThat;
import static org.testfx.matcher.base.NodeMatchers.isVisible;
import static org.testfx.matcher.control.LabeledMatchers.hasText;

@ExtendWith(ApplicationExtension.class)
class LoginE2ETest {

    private Database database;

    @Start
    public void start(Stage stage) throws Exception {
        // Setup Test Environment
        ServiceContainer.reset();
        
        // We use the test database.properties (ensure it exists and points to test db)
        database = new Database(); 
        CryptoService crypto = new CryptoService();
        UserService userService = new UserService(database, crypto);
        
        ServiceContainer.inject(database, crypto, userService);

        // Register a test user
        try {
             if (database.findByUsername("testuser").isEmpty()) {
                 userService.register("testuser", "password");
             }
        } catch (Exception e) {
            // Ignore if already exists
        }

        Parent root = FXMLLoader.load(getClass().getResource("/com/project021/demo1/views/auth.fxml"));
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
            robot.lookup("#usernameField").queryAs(TextField.class).setText("testuser");
            robot.lookup("#passwordField").queryAs(TextField.class).setText("password");
            robot.lookup("#loginButton").queryAs(Button.class).fire();
        });
        
        // Wait for window change or check for logout button
        // Since window change is async, we might need verifyThat with timeout or retry
        // Simple verification for now: check if logout button is present in the new scene
        verifyThat("#logoutButton", isVisible()); 
    }
}
