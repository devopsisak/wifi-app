
import javax.swing.*;
import java.awt.*;
import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;
import java.util.regex.Pattern;

public class main {

    // ================= CONFIGURATION =================

    private static final String SERVER_URL =
        "https://macisak.pythonanywhere.com/api/status/";

    private static final String PASS_HASH =
        "c0fa4389e77a9daac9507f5a6e2e154d91d763483aecda35ae59bee05de32ca6";

    private static final String CLASS_KEY =
        "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";

    private static final String APP_KEY =
        "Software\\MacChangerGUI";

    private static final Pattern HEX_MAC =
        Pattern.compile("[0-9A-Fa-f]{12}");

    private static final SecureRandom RANDOM = new SecureRandom();

    // ================= GUI COMPONENTS =================

    private JFrame frame;
    private JComboBox<Adapter> adapterCombo;
    private JTextField macField;

    private JLabel originalLabel;
    private JLabel currentLabel;
    private JLabel statusLabel;

    private volatile boolean killing = false;

    private ScheduledExecutorService watcher;

    // ================= ADAPTER CLASS =================

    private static class Adapter {

        String index;
        String name;
        String guid;
        String currentMac;

        Adapter(String index, String name,
                String guid, String currentMac) {

            this.index = index;
            this.name = name;
            this.guid = guid;
            this.currentMac = currentMac;
        }

        String registryPath() {
            return CLASS_KEY + "\\" + index;
        }

        @Override
        public String toString() {
            return name;
        }
    }

    // ================= MAIN =================

    public static void main(String[] args) {

        if (!System.getProperty("os.name")
                .toLowerCase(Locale.ROOT).contains("windows")) {

            JOptionPane.showMessageDialog(
                null,
                "This application requires Windows."
            );
            return;
        }

        if (!serverAllowed()) {

            restoreAllChanged();

            JOptionPane.showMessageDialog(
                null,
                "This application is disabled by the owner."
            );

            return;
        }

        SwingUtilities.invokeLater(() -> {

            main app = new main();

            if (app.login()) {

                app.startWatcher();
                app.createMainWindow();
            }
        });
    }

    // ================= POWERSHELL =================

    private static String psQuote(String value) {

        return "'" + value.replace("'", "''") + "'";
    }

    private static String runPowerShell(String script)
            throws Exception {

        ProcessBuilder pb = new ProcessBuilder(
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script
        );

        pb.redirectErrorStream(true);

        Process process = pb.start();

        ByteArrayOutputStream output =
            new ByteArrayOutputStream();

        try (InputStream in = process.getInputStream()) {

            byte[] buffer = new byte[4096];
            int count;

            while ((count = in.read(buffer)) != -1) {
                output.write(buffer, 0, count);
            }
        }

        if (!process.waitFor(45, TimeUnit.SECONDS)) {

            process.destroyForcibly();

            throw new IOException(
                "PowerShell execution timed out."
            );
        }

        String result =
            output.toString(StandardCharsets.UTF_8);

        if (process.exitValue() != 0) {
            throw new IOException(result.trim());
        }

        return result.trim();
    }

    private static String runCommand(String... command)
            throws Exception {

        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);

        Process process = pb.start();

        ByteArrayOutputStream output =
            new ByteArrayOutputStream();

        try (InputStream in = process.getInputStream()) {

            byte[] buffer = new byte[2048];
            int count;

            while ((count = in.read(buffer)) != -1) {
                output.write(buffer, 0, count);
            }
        }

        if (!process.waitFor(20, TimeUnit.SECONDS)) {

            process.destroyForcibly();

            throw new IOException("Command timed out.");
        }

        String result =
            output.toString(StandardCharsets.UTF_8);

        if (process.exitValue() != 0) {
            throw new IOException(result.trim());
        }

        return result.trim();
    }

    // ================= ADAPTER DETECTION =================

    private static List<Adapter> getAdapters()
            throws Exception {

        String script =
            "$base=" + psQuote("HKLM:\\" + CLASS_KEY) + ";" +

            "$nets=Get-NetAdapter -IncludeHidden " +
            "-ErrorAction SilentlyContinue;" +

            "Get-ChildItem -LiteralPath $base | ForEach-Object {" +

            "$p=Get-ItemProperty -LiteralPath $_.PSPath;" +

            "if($p.DriverDesc -and $p.NetCfgInstanceId) {" +

            "$g=[string]$p.NetCfgInstanceId;" +

            "$type=$p.'*IfType';" +

            "$n=$nets | Where-Object {" +
            "$_.InterfaceGuid.ToString().Trim('{}') -eq " +
            "$g.Trim('{}')" +
            "} | Select-Object -First 1;" +

            "if($n -and " +
            "(!$type -or $type -eq 6 -or $type -eq 71) -and " +
            "$p.DriverDesc -notmatch 'Virtual|Miniport|Kernel Debug') {" +

            "$name=[Convert]::ToBase64String(" +
            "[Text.Encoding]::UTF8.GetBytes([string]$p.DriverDesc));" +

            "$guid=[Convert]::ToBase64String(" +
            "[Text.Encoding]::UTF8.GetBytes($g));" +

            "$mac=[Convert]::ToBase64String(" +
            "[Text.Encoding]::UTF8.GetBytes([string]$n.MacAddress));" +

            "Write-Output ($_.PSChildName+'|'+$name+'|'+$guid+'|'+$mac);" +

            "}" +
            "}" +
            "}";

        String output = runPowerShell(script);

        List<Adapter> result = new ArrayList<>();

        if (output.isEmpty()) {
            return result;
        }

        for (String line : output.split("\\R")) {

            String[] parts = line.trim().split("\\|", -1);

            if (parts.length != 4) {
                continue;
            }

            try {

                String name = decodeBase64(parts[1]);
                String guid = decodeBase64(parts[2]);
                String mac = decodeBase64(parts[3]);

                result.add(new Adapter(
                    parts[0],
                    name,
                    guid,
                    mac
                ));

            } catch (Exception ignored) {
                // Ignore invalid adapter information.
            }
        }

        return result;
    }

    private static String decodeBase64(String value) {

        return new String(
            Base64.getDecoder().decode(value),
            StandardCharsets.UTF_8
        );
    }

    // ================= REGISTRY =================

    private static String registryGet(
            String path, String name) {

        try {

            String script =
                "$v=Get-ItemPropertyValue -LiteralPath " +
                psQuote(path) +
                " -Name " + psQuote(name) +
                " -ErrorAction SilentlyContinue;" +

                "if($null -ne $v){" +
                "[Console]::Write([string]$v)" +
                "}";

            return runPowerShell(script);

        } catch (Exception e) {

            return "";
        }
    }

    private static void registrySet(
            String root,
            String path,
            String name,
            String value) throws Exception {

        runCommand(
            "reg.exe",
            "add",
            root + "\\" + path,
            "/v", name,
            "/t", "REG_SZ",
            "/d", value,
            "/f"
        );
    }

    private static void registryDelete(
            String root,
            String path,
            String name) throws Exception {

        runCommand(
            "reg.exe",
            "delete",
            root + "\\" + path,
            "/v", name,
            "/f"
        );
    }

    private static String getOverride(Adapter a) {

        return registryGet(
            "HKLM:\\" + a.registryPath(),
            "NetworkAddress"
        );
    }

    private static void saveOriginal(
            Adapter a, String mac) throws Exception {

        registrySet(
            "HKCU",
            APP_KEY,
            a.guid,
            mac
        );
    }

    private static String loadOriginal(Adapter a) {

        return registryGet(
            "HKCU:\\" + APP_KEY,
            a.guid
        );
    }

    // ================= ORIGINAL MAC =================

    private static String getOriginal(Adapter a) {

        String override = getOverride(a);

        if (override.isEmpty()) {

            if (a.currentMac != null &&
                    !a.currentMac.isEmpty()) {

                try {

                    if (loadOriginal(a).isEmpty()) {
                        saveOriginal(a, a.currentMac);
                    }

                } catch (Exception e) {
                    System.err.println(e.getMessage());
                }

                return formatMac(a.currentMac);
            }
        }

        String saved = loadOriginal(a);

        if (saved.isEmpty()) {
            return "Unknown";
        }

        return formatMac(saved);
    }

    // ================= MAC HELPERS =================

    private static String normalizeMac(String input) {

        String mac = input
            .replace(":", "")
            .replace("-", "")
            .replace(" ", "")
            .trim();

        if (!HEX_MAC.matcher(mac).matches()) {
            return null;
        }

        return mac.toUpperCase(Locale.ROOT);
    }

    private static String formatMac(String mac) {

        String normalized = normalizeMac(mac);

        if (normalized == null) {
            return mac;
        }

        return normalized.replaceAll(
            "(.{2})(?!$)",
            "$1:"
        );
    }

    private static String randomMac() {

        byte[] bytes = new byte[6];

        RANDOM.nextBytes(bytes);

        // Locally administered unicast MAC.
        bytes[0] = (byte)((bytes[0] & 0xFC) | 0x02);

        StringBuilder result = new StringBuilder();

        for (byte b : bytes) {

            result.append(
                String.format("%02X", b & 0xFF)
            );
        }

        return formatMac(result.toString());
    }

    // ================= PASSWORD SHA-256 =================

    private static String sha256(String input)
            throws Exception {

        MessageDigest digest =
            MessageDigest.getInstance("SHA-256");

        byte[] hash = digest.digest(
            input.getBytes(StandardCharsets.UTF_8)
        );

        StringBuilder result = new StringBuilder();

        for (byte b : hash) {

            result.append(
                String.format("%02x", b & 0xFF)
            );
        }

        return result.toString();
    }

    // ================= LOGIN =================

    private boolean login() {

        int attempts = 0;

        while (attempts < 3) {

            JPasswordField passwordField =
                new JPasswordField(20);

            int option = JOptionPane.showConfirmDialog(
                null,
                passwordField,
                "MAC Changer Login",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
            );

            if (option != JOptionPane.OK_OPTION) {
                return false;
            }

            char[] password = passwordField.getPassword();

            if (password.length == 0) {
                continue;
            }

            try {

                String entered = sha256(
                    new String(password)
                );

                boolean valid = MessageDigest.isEqual(
                    entered.getBytes(StandardCharsets.UTF_8),
                    PASS_HASH.getBytes(StandardCharsets.UTF_8)
                );

                Arrays.fill(password, '\0');

                if (valid) {
                    return true;
                }

            } catch (Exception e) {

                Arrays.fill(password, '\0');

                JOptionPane.showMessageDialog(
                    null,
                    "Password verification error: " + e.getMessage()
                );

                return false;
            }

            attempts++;

            JOptionPane.showMessageDialog(
                null,
                attempts >= 3
                    ? "Too many wrong attempts."
                    : "Wrong password."
            );
        }

        return false;
    }

    // ================= SERVER STATUS =================

    private static boolean serverAllowed() {

        try {

            HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(1500))
                .build();

            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(SERVER_URL))
                .timeout(Duration.ofMillis(1500))
                .GET()
                .build();

            HttpResponse<String> response = client.send(
                request,
                HttpResponse.BodyHandlers.ofString()
            );

            if (response.statusCode() == 200) {

                String body = response.body();

                if (body.contains("\"enabled\":false") ||
                    body.contains("\"enabled\": false")) {

                    return false;
                }
            }

        } catch (Exception ignored) {
            // Offline: preserve original fail-open behavior.
        }

        return true;
    }

    // ================= RESTART ADAPTER =================

    private static void restartAdapter(Adapter a)
            throws Exception {

        String script =
            "$g=[guid]" + psQuote(a.guid) + ";" +

            "$n=Get-NetAdapter -IncludeHidden | " +
            "Where-Object {$_.InterfaceGuid -eq $g};" +

            "if($n){" +
            "$n | Restart-NetAdapter -Confirm:$false -ErrorAction Stop" +
            "}else{" +
            "throw 'Adapter not found.'" +
            "}";

        runPowerShell(script);
    }

    // ================= RESTORE ALL =================

    private static void restoreAllChanged() {

        try {

            List<Adapter> adapters = getAdapters();

            for (Adapter a : adapters) {

                String override = getOverride(a);

                if (override.isEmpty()) {
                    continue;
                }

                String original = loadOriginal(a);

                if (original.isEmpty()) {
                    continue;
                }

                try {

                    registryDelete(
                        "HKLM",
                        a.registryPath(),
                        "NetworkAddress"
                    );

                    restartAdapter(a);

                } catch (Exception e) {

                    System.err.println(
                        "Restore failed for " +
                        a.name + ": " + e.getMessage()
                    );
                }
            }

        } catch (Exception e) {

            System.err.println(
                "Restore error: " + e.getMessage()
            );
        }
    }

    // ================= BACKGROUND WATCHER =================

    private void startWatcher() {

        watcher = Executors.newSingleThreadScheduledExecutor();

        watcher.scheduleAtFixedRate(() -> {

            if (!serverAllowed()) {

                killing = true;

                restoreAllChanged();

                SwingUtilities.invokeLater(() -> {

                    JOptionPane.showMessageDialog(
                        frame,
                        "Application disabled by owner. " +
                        "Original MAC restoration attempted."
                    );

                    if (watcher != null) {
                        watcher.shutdownNow();
                    }

                    System.exit(0);
                });
            }

        }, 4, 4, TimeUnit.SECONDS);
    }

    // ================= MAIN WINDOW =================

    private void createMainWindow() {

        frame = new JFrame("MAC Address Changer");

        frame.setSize(540, 360);

        frame.setDefaultCloseOperation(
            JFrame.EXIT_ON_CLOSE
        );

        frame.setLocationRelativeTo(null);
        frame.setResizable(false);

        JPanel panel = new JPanel(null);

        panel.setBackground(
            new Color(245, 247, 250)
        );

        Font font = new Font(
            "Segoe UI",
            Font.PLAIN,
            14
        );

        JLabel adapterLabel =
            new JLabel("Network Adapter:");

        adapterLabel.setBounds(20, 15, 300, 25);
        adapterLabel.setFont(font);

        panel.add(adapterLabel);

        adapterCombo = new JComboBox<>();

        adapterCombo.setBounds(20, 42, 480, 30);
        adapterCombo.setFont(font);

        panel.add(adapterCombo);

        originalLabel = new JLabel("Original MAC: -");

        originalLabel.setBounds(20, 85, 480, 25);
        originalLabel.setFont(font);

        panel.add(originalLabel);

        currentLabel = new JLabel("Current MAC: -");

        currentLabel.setBounds(20, 115, 480, 25);
        currentLabel.setFont(font);

        panel.add(currentLabel);

        JLabel macLabel =
            new JLabel("New MAC Address:");

        macLabel.setBounds(20, 155, 300, 25);
        macLabel.setFont(font);

        panel.add(macLabel);

        macField = new JTextField();

        macField.setBounds(20, 182, 300, 30);
        macField.setFont(font);

        panel.add(macField);

        JButton randomButton =
            new JButton("Random MAC");

        randomButton.setBounds(335, 182, 165, 30);

        panel.add(randomButton);

        JButton applyButton =
            new JButton("Apply (Change MAC)");

        applyButton.setBounds(20, 230, 175, 38);

        panel.add(applyButton);

        JButton restoreButton =
            new JButton("Restore Original");

        restoreButton.setBounds(205, 230, 145, 38);

        panel.add(restoreButton);

        JButton refreshButton =
            new JButton("Refresh");

        refreshButton.setBounds(360, 230, 140, 38);

        panel.add(refreshButton);

        statusLabel = new JLabel(
            "Select an adapter and enter a MAC."
        );

        statusLabel.setBounds(20, 285, 490, 35);

        statusLabel.setFont(
            new Font("Segoe UI", Font.PLAIN, 12)
        );

        panel.add(statusLabel);

        frame.add(panel);

        adapterCombo.addActionListener(e -> showInfo());

        randomButton.addActionListener(e -> {

            macField.setText(randomMac());

            statusLabel.setText(
                "Random MAC generated. Click Apply to use it."
            );
        });

        applyButton.addActionListener(e -> doApply());

        restoreButton.addActionListener(e -> doRestore());

        refreshButton.addActionListener(e -> loadAdapters());

        loadAdapters();

        frame.setVisible(true);
    }

    // ================= LOAD ADAPTERS =================

    private void loadAdapters() {

        adapterCombo.removeAllItems();

        try {

            List<Adapter> adapters = getAdapters();

            for (Adapter a : adapters) {
                adapterCombo.addItem(a);
            }

            if (adapters.isEmpty()) {

                statusLabel.setText(
                    "No supported network adapters found."
                );

            } else {

                adapterCombo.setSelectedIndex(0);

                showInfo();

                statusLabel.setText("Adapters refreshed.");
            }

        } catch (Exception e) {

            statusLabel.setText(
                "Adapter error: " + e.getMessage()
            );
        }
    }

    // ================= SELECTED ADAPTER =================

    private Adapter selectedAdapter() {

        return (Adapter) adapterCombo.getSelectedItem();
    }

    // ================= SHOW INFORMATION =================

    private void showInfo() {

        Adapter a = selectedAdapter();

        if (a == null) {

            originalLabel.setText("Original MAC: -");
            currentLabel.setText("Current MAC: -");

            return;
        }

        originalLabel.setText(
            "Original MAC: " + getOriginal(a)
        );

        currentLabel.setText(
            "Current MAC: " +
            (a.currentMac == null || a.currentMac.isEmpty()
                ? "Not connected / unknown"
                : a.currentMac)
        );
    }

    // ================= APPLY MAC =================

    private void doApply() {

        if (killing) return;

        Adapter a = selectedAdapter();

        if (a == null) {

            showError("No adapter selected.");

            return;
        }

        String mac = normalizeMac(macField.getText());

        if (mac == null) {

            showError(
                "Wrong MAC format.\n" +
                "Example: 02:1A:2B:3C:4D:5E"
            );

            return;
        }

        int firstByte = Integer.parseInt(
            mac.substring(0, 2), 16
        );

        if ((firstByte & 1) != 0) {

            showError(
                "First byte must be even. " +
                "Multicast MAC is not allowed."
            );

            return;
        }

        try {

            // Save original MAC before modification.
            String original = getOriginal(a);

            if ("Unknown".equals(original)) {

                showError(
                    "Original MAC could not be identified. " +
                    "Cannot safely save it."
                );

                return;
            }

            registrySet(
                "HKLM",
                a.registryPath(),
                "NetworkAddress",
                mac
            );

            statusLabel.setText(
                "Restarting adapter. Please wait..."
            );

            setButtonsEnabled(false);

            new SwingWorker<Void, Void>() {

                @Override
                protected Void doInBackground()
                        throws Exception {

                    restartAdapter(a);

                    Thread.sleep(2500);

                    return null;
                }

                @Override
                protected void done() {

                    setButtonsEnabled(true);

                    try {

                        get();

                        loadAdapters();

                        statusLabel.setText(
                            "MAC change applied. Verify current MAC."
                        );

                    } catch (Exception e) {

                        statusLabel.setText(
                            "Restart error: " + e.getMessage()
                        );
                    }
                }

            }.execute();

        } catch (Exception e) {

            showError(
                "Failed to apply MAC: " + e.getMessage()
            );
        }
    }

    // ================= RESTORE MAC =================

    private void doRestore() {

        if (killing) return;

        Adapter a = selectedAdapter();

        if (a == null) {

            showError("No adapter selected.");

            return;
        }

        try {

            String override = getOverride(a);

            if (override.isEmpty()) {

                statusLabel.setText(
                    "Already using the original MAC."
                );

                return;
            }

            if (loadOriginal(a).isEmpty()) {

                showError(
                    "Saved original MAC not found. " +
                    "Automatic restoration is unsafe."
                );

                return;
            }

            registryDelete(
                "HKLM",
                a.registryPath(),
                "NetworkAddress"
            );

            statusLabel.setText(
                "Restoring original MAC. Please wait..."
            );

            setButtonsEnabled(false);

            new SwingWorker<Void, Void>() {

                @Override
                protected Void doInBackground()
                        throws Exception {

                    restartAdapter(a);

                    Thread.sleep(2500);

                    return null;
                }

                @Override
                protected void done() {

                    setButtonsEnabled(true);

                    try {

                        get();

                        loadAdapters();

                        statusLabel.setText(
                            "Original MAC restored."
                        );

                    } catch (Exception e) {

                        statusLabel.setText(
                            "Restore error: " + e.getMessage()
                        );
                    }
                }

            }.execute();

        } catch (Exception e) {

            showError(
                "Restore failed: " + e.getMessage()
            );
        }
    }

    // ================= BUTTON CONTROL =================

    private void setButtonsEnabled(boolean enabled) {

        if (adapterCombo != null) {
            adapterCombo.setEnabled(enabled);
        }

        if (macField != null) {
            macField.setEnabled(enabled);
        }
    }

    // ================= ERROR MESSAGE =================

    private void showError(String message) {

        JOptionPane.showMessageDialog(
            frame,
            message,
            "Error",
            JOptionPane.ERROR_MESSAGE
        );
    }
}
