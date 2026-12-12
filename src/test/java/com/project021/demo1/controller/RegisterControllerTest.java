package com.project021.demo1.controller;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import static org.mockito.ArgumentMatchers.anyString;
import org.mockito.Mock;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import org.mockito.MockitoAnnotations;
import org.testfx.api.FxRobot;
import org.testfx.framework.junit5.ApplicationExtension;
import org.testfx.framework.junit5.Start;

import com.project021.demo1.service.UserService;
import com.project021.demo1.utils.ViewNavigator;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.TextField;
import javafx.stage.Stage;

@ExtendWith(ApplicationExtension.class)
class RegisterControllerTest {

    @Mock
    private UserService userService;
    @Mock
    private ViewNavigator navigator;

    private AutoCloseable closeable;

    @Start
    public void start(Stage stage) throws Exception {
        closeable = MockitoAnnotations.openMocks(this);

        FXMLLoader loader = new FXMLLoader(getClass().getResource("/com/project021/demo1/views/register.fxml"));
        loader.setControllerFactory(controllerClass -> {
            if (controllerClass == RegisterController.class) {
                return new RegisterController(userService, navigator);
            }
            throw new IllegalArgumentException("Unexpected controller: " + controllerClass.getName());
        });
        Parent root = loader.load();
        stage.setScene(new Scene(root));
        stage.show();
    }

    @BeforeEach
    void setUp() {
        reset(userService, navigator);
    }

    @AfterEach
    void tearDown() throws Exception {
        closeable.close();
    }

    @Test
    void testRegisterSuccess(FxRobot robot) throws Exception {
        String username = "newuser";
        String password = "password123";

        doNothing().when(userService).register(username, password);

        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText(username);
            robot.lookup("#passwordField").queryAs(TextField.class).setText(password);
            robot.lookup("#confirmPasswordField").queryAs(TextField.class).setText(password);
            robot.lookup("#registerButton").queryAs(Button.class).fire();
        });

        verify(userService).register(username, password);
        verify(navigator).closeWindow(org.mockito.ArgumentMatchers.any());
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

    @Test
    void testRegisterEmptyUsername(FxRobot robot) throws Exception {
        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText("");
            robot.lookup("#passwordField").queryAs(TextField.class).setText("password123");
            robot.lookup("#confirmPasswordField").queryAs(TextField.class).setText("password123");
            robot.lookup("#registerButton").queryAs(Button.class).fire();
        });

        verify(userService, never()).register(anyString(), anyString());
    }

    @Test
    void testRegisterEmptyPassword(FxRobot robot) throws Exception {
        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText("newuser");
            robot.lookup("#passwordField").queryAs(TextField.class).setText("");
            robot.lookup("#confirmPasswordField").queryAs(TextField.class).setText("");
            robot.lookup("#registerButton").queryAs(Button.class).fire();
        });

        verify(userService, never()).register(anyString(), anyString());
    }
}
