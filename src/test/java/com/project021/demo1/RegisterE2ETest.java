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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.testfx.api.FxRobot;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;

import java.io.File;

import static org.testfx.api.FxAssert.verifyThat;
import static org.testfx.matcher.base.NodeMatchers.isVisible;

@ExtendWith(ApplicationExtension.class)
class RegisterE2ETest {

    private Database database;

    @Start
    public void start(Stage stage) throws Exception {
        ServiceContainer.reset();
        
        database = new Database(); 
        CryptoService crypto = new CryptoService();
        UserService userService = new UserService(database, crypto);
        
        ServiceContainer.inject(database, crypto, userService);

        Parent root = FXMLLoader.load(getClass().getResource("/com/project021/demo1/views/register.fxml"));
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
    void testRegisterSuccess(FxRobot robot) {
        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText("reguser");
            robot.lookup("#passwordField").queryAs(TextField.class).setText("regpass");
            robot.lookup("#confirmPasswordField").queryAs(TextField.class).setText("regpass");
            robot.lookup("#registerButton").queryAs(Button.class).fire();
        });
        
        // Assuming success closes the window or shows success alert
        // Since we can't easily check Alert content with simple matchers without setup,
        // we might check if database has the user.
        // Or if the window closed (if that's the behavior).
        
        // Wait a bit for async DB op
        try { Thread.sleep(500); } catch (InterruptedException e) {}
        
        assert(database.findByUsername("reguser").isPresent());
    }
}
