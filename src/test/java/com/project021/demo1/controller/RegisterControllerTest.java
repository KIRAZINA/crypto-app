package com.project021.demo1.controller;

import javafx.scene.control.Button;
import javafx.scene.control.TextField;
import com.project021.demo1.database.Database;
import com.project021.demo1.service.CryptoService;
import com.project021.demo1.service.UserService;
import com.project021.demo1.utils.ServiceContainer;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.testfx.api.FxRobot;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(ApplicationExtension.class)
class RegisterControllerTest {

    @Mock
    private Database database;
    @Mock
    private CryptoService cryptoService;
    @Mock
    private UserService userService;

    private AutoCloseable closeable;

    @Start
    public void start(Stage stage) throws Exception {
        closeable = MockitoAnnotations.openMocks(this);
        ServiceContainer.reset();
        ServiceContainer.inject(database, cryptoService, userService);

        FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/project021/demo1/views/register.fxml"));
        Parent root = loader.load();
        stage.setScene(new Scene(root));
        stage.show();
    }

    @AfterEach
    void tearDown() throws Exception {
        ServiceContainer.reset();
        closeable.close();
    }

    @Test
    void testRegisterSuccess(FxRobot robot) throws Exception {
        String username = "newuser";
        String password = "password";

        doNothing().when(userService).register(anyString(), anyString());

        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText(username);
            robot.lookup("#passwordField").queryAs(TextField.class).setText(password);
            robot.lookup("#confirmPasswordField").queryAs(TextField.class).setText(password);
            robot.lookup("#registerButton").queryAs(Button.class).fire();
        });

        verify(userService).register(username, password);
    }

    @Test
    void testRegisterMismatchPassword(FxRobot robot) throws Exception {
        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText("user");
            robot.lookup("#passwordField").queryAs(TextField.class).setText("pass1");
            robot.lookup("#confirmPasswordField").queryAs(TextField.class).setText("pass2");
            robot.lookup("#registerButton").queryAs(Button.class).fire();
        });

        verify(userService, never()).register(anyString(), anyString());
    }

    @Test
    void testRegisterEmptyFields(FxRobot robot) throws Exception {
        robot.interact(() -> robot.lookup("#registerButton").queryAs(Button.class).fire());
        verify(userService, never()).register(anyString(), anyString());
    }
}
