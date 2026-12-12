package com.project021.demo1.controller;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import org.mockito.Mock;
import static org.mockito.Mockito.doAnswer;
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
        char[][] submitted = new char[1][];

        doAnswer(invocation -> {
            // The controller wipes its buffer in a finally block, so capture the
            // submitted password at invocation time.
            char[] buffer = invocation.getArgument(1);
            submitted[0] = buffer;
            assertEquals(password, new String(buffer));
            return null;
        }).when(userService).register(org.mockito.ArgumentMatchers.eq(username), any(char[].class));

        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText(username);
            robot.lookup("#passwordField").queryAs(TextField.class).setText(password);
            robot.lookup("#confirmPasswordField").queryAs(TextField.class).setText(password);
            robot.lookup("#registerButton").queryAs(Button.class).fire();
        });

        org.junit.jupiter.api.Assertions.assertArrayEquals(new char[password.length()], submitted[0],
                "RegisterController must zero its password buffers in the finally block");
        verify(userService).register(org.mockito.ArgumentMatchers.eq(username), any(char[].class));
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

        verify(userService, never()).register(anyString(), any(char[].class));
    }

    @Test
    void testRegisterEmptyFields(FxRobot robot) throws Exception {
        robot.interact(() -> robot.lookup("#registerButton").queryAs(Button.class).fire());
        verify(userService, never()).register(anyString(), any(char[].class));
    }

    @Test
    void testRegisterEmptyUsername(FxRobot robot) throws Exception {
        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText("");
            robot.lookup("#passwordField").queryAs(TextField.class).setText("password123");
            robot.lookup("#confirmPasswordField").queryAs(TextField.class).setText("password123");
            robot.lookup("#registerButton").queryAs(Button.class).fire();
        });

        verify(userService, never()).register(anyString(), any(char[].class));
    }

    @Test
    void testRegisterEmptyPassword(FxRobot robot) throws Exception {
        robot.interact(() -> {
            robot.lookup("#usernameField").queryAs(TextField.class).setText("newuser");
            robot.lookup("#passwordField").queryAs(TextField.class).setText("");
            robot.lookup("#confirmPasswordField").queryAs(TextField.class).setText("");
            robot.lookup("#registerButton").queryAs(Button.class).fire();
        });

        verify(userService, never()).register(anyString(), any(char[].class));
    }
}
