package com.project021.demo1.utils;

import java.io.IOException;
import java.util.Objects;
import java.util.function.Consumer;

import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.Node;
import javafx.stage.Stage;

/**
 * Centralizes FXML loading and stage/scene transitions.
 *
 * <p>Every loader is configured with the shared {@link ControllerFactory}, so
 * controllers created by FXML receive the same injected service graph on every
 * navigation.</p>
 */
public class ViewNavigator {

    public static final String AUTH_VIEW = "/com/project021/demo1/views/auth.fxml";
    public static final String REGISTER_VIEW = "/com/project021/demo1/views/register.fxml";
    public static final String MAIN_VIEW = "/com/project021/demo1/views/main.fxml";
    public static final String FILE_ENCRYPT_VIEW = "/com/project021/demo1/views/file_encrypt.fxml";

    private final ControllerFactory controllerFactory;

    public ViewNavigator(ControllerFactory controllerFactory) {
        this.controllerFactory = Objects.requireNonNull(controllerFactory, "ControllerFactory cannot be null");
        this.controllerFactory.setViewNavigator(this);
    }

    public <C> LoadedView<C> load(String fxmlResource) throws IOException {
        FXMLLoader loader = new FXMLLoader(ViewNavigator.class.getResource(
                Objects.requireNonNull(fxmlResource, "FXML resource cannot be null")));
        loader.setControllerFactory(controllerFactory);
        Parent root = loader.load();
        return new LoadedView<>(root, loader.getController());
    }

    public <C> void showNewWindow(String fxmlResource, String title, Consumer<C> initializer) throws IOException {
        LoadedView<C> view = load(fxmlResource);
        applyInitializer(view.controller(), initializer);

        Stage stage = new Stage();
        stage.setTitle(title);
        stage.setScene(new Scene(view.root()));
        stage.show();
    }

    public <C> void switchScene(Stage stage, String fxmlResource, String title,
                                Consumer<C> initializer) throws IOException {
        LoadedView<C> view = load(fxmlResource);
        applyInitializer(view.controller(), initializer);

        stage.setScene(new Scene(view.root()));
        stage.setTitle(title);
        stage.show();
    }

    public void closeWindow(Node node) {
        if (node != null && node.getScene() != null && node.getScene().getWindow() instanceof Stage stage) {
            stage.close();
        }
    }

    private <C> void applyInitializer(C controller, Consumer<C> initializer) {
        if (controller != null && initializer != null) {
            initializer.accept(controller);
        }
    }

    public record LoadedView<C>(Parent root, C controller) {
    }
}
