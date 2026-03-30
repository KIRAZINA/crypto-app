module com.project021.demo1 {
    requires javafx.controls;
    requires javafx.fxml;
    requires java.sql;
    requires com.zaxxer.hikari;
    requires org.slf4j;
    requires jbcrypt;
    requires org.xerial.sqlitejdbc;

    opens com.project021.demo1 to javafx.graphics;
    opens com.project021.demo1.controller to javafx.fxml;
    opens com.project021.demo1.model to javafx.base;

    exports com.project021.demo1;
}
