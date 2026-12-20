package com.kix.decompile

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Environment
import android.provider.OpenableColumns
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.core.content.FileProvider
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.DiscFull
import androidx.compose.material.icons.filled.FilePresent
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Divider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.text.DateFormat
import java.util.Date
import java.util.Locale

private val Ink = Color(0xFF0B0E13)
private val Panel = Color(0xFF141A22)
private val PanelRaised = Color(0xFF1A222D)
private val Stroke = Color(0xFF27313D)
private val Mint = Color(0xFF61E6B5)
private val Sky = Color(0xFF79B9FF)
private val Violet = Color(0xFFB59AFF)
private val White = Color(0xFFF3F6FA)
private val Muted = Color(0xFF8D9AAA)
private val Amber = Color(0xFFF2C879)

data class ProjectEntry(
    val name: String,
    val originalName: String,
    val extension: String,
    val size: Long,
    val createdAt: Long,
    val folderPath: String
)

private enum class AppTab(val label: String, val icon: ImageVector) {
    HOME("Home", Icons.Filled.Home),
    PROJECTS("Projects", Icons.Filled.FolderOpen),
    TOOLS("Tools", Icons.Filled.Build),
    SETTINGS("Settings", Icons.Filled.Settings)
}

class MainActivity : ComponentActivity() {
    var storageReady by mutableStateOf(false)
        private set
    var storagePath by mutableStateOf("/storage/emulated/0/decompileKIX/FILES")
        private set

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        refreshStorage()
        window.statusBarColor = android.graphics.Color.rgb(11, 14, 19)
        window.navigationBarColor = android.graphics.Color.rgb(11, 14, 19)
        setContent {
            MaterialTheme(
                colorScheme = androidx.compose.material3.darkColorScheme(
                    background = Ink,
                    surface = Panel,
                    primary = Mint,
                    secondary = Sky,
                    onBackground = White,
                    onSurface = White
                )
            ) {
                DecompileKixApp(
                    storageReady = storageReady,
                    storagePath = storagePath,
                    onRequestStorage = ::requestStorageAccess
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshStorage()
    }

    private fun refreshStorage() {
        storageReady = Environment.isExternalStorageManager()
        if (storageReady) {
            val root = File(Environment.getExternalStorageDirectory(), "decompileKIX/FILES")
            if (!root.exists()) root.mkdirs()
            storagePath = root.absolutePath
        }
    }

    private fun requestStorageAccess() {
        try {
            val intent = Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:$packageName")
            )
            startActivity(intent)
        } catch (_: Exception) {
            startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
        }
    }
}

@Composable
private fun DecompileKixApp(
    storageReady: Boolean,
    storagePath: String,
    onRequestStorage: () -> Unit
) {
    val context = LocalContext.current
    val activity = context as? MainActivity
    val scope = rememberCoroutineScope()
    var activeTab by remember { mutableStateOf(AppTab.HOME) }
    var projects by remember(storageReady) {
        mutableStateOf(if (storageReady) readProjects(storagePath) else emptyList())
    }
    var selectedProject by remember { mutableStateOf<ProjectEntry?>(null) }
    var showPermissionDialog by remember(storageReady) { mutableStateOf(!storageReady) }
    var isImporting by remember { mutableStateOf(false) }
    var isDecompiling by remember { mutableStateOf(false) }
    var analysisMessage by remember { mutableStateOf("") }
    var projectRefreshToken by remember { mutableStateOf(0) }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNotEmpty()) {
            if (!storageReady) {
                showPermissionDialog = true
            } else {
                scope.launch {
                    isImporting = true
                    try {
                        val imported = withContext(Dispatchers.IO) {
                            importFiles(context, uris, storagePath)
                        }
                        projects = withContext(Dispatchers.IO) { readProjects(storagePath) }
                        selectedProject = imported
                        activeTab = AppTab.PROJECTS
                        val itemCount = uris.size
                        Toast.makeText(
                            context,
                            if (itemCount > 1) "$itemCount files added to one project" else "File added to your workspace",
                            Toast.LENGTH_LONG
                        ).show()
                    } catch (error: Exception) {
                        Toast.makeText(
                            context,
                            "Import failed: ${error.message ?: "Unknown error"}",
                            Toast.LENGTH_LONG
                        ).show()
                    } finally {
                        isImporting = false
                    }
                }
            }
        }
    }

    fun startImport() {
        if (storageReady) {
            filePicker.launch(arrayOf("*/*"))
        } else {
            showPermissionDialog = true
        }
    }

    fun startDecompile(project: ProjectEntry) {
        if (isDecompiling) return
        scope.launch {
            isDecompiling = true
            analysisMessage = "Preparing the on-device analysis engine..."
            try {
                val resultMessage = withContext(Dispatchers.IO) {
                    val inputDirectory = File(project.folderPath, "input")
                    val inputFile = projectInputFile(project)
                    if (inputFile == null) {
                        "Analysis failed: the imported input file is missing."
                    } else {
                        val outputRoot = File(project.folderPath, "output")
                    val extension = project.extension.uppercase(Locale.ROOT)
                    when {
                            // Route both console formats through the shared analyzer.
                            // PS-X EXE and iNES/NES 2.0 are selected by their own file signatures.
                            ConsoleRomAnalyzer.supports(inputFile) ->
                                ConsoleRomAnalyzer.analyze(inputFile, File(outputRoot, "console-rom")) { stage, current, total ->
                                    activity?.runOnUiThread {
                                        analysisMessage = if (total > 0 && stage.contains("Tracing")) {
                                            "$stage · $current / $total states"
                                        } else stage
                                    }
                                }

                            extension in setOf("ISO", "IMG", "MDF", "NRG", "CUE") ||
                                (extension == "BIN" && Iso9660Engine.supports(inputFile)) -> {
                                val ps2VuEligible = File(outputRoot, "ps2-vu-eligible.txt")
                                ps2VuEligible.delete()
                                val isoMessage = Iso9660Engine.inspectAndExtract(inputFile, File(outputRoot, "iso9660"))
                                val extractedRoot = File(outputRoot, "iso9660/files")
                                val bootRelativePath = File(outputRoot, "iso9660/boot-entry.txt")
                                    .takeIf { it.isFile }
                                    ?.readText(Charsets.UTF_8)
                                    ?.trim()
                                    ?.takeIf { it.isNotBlank() }
                                val bootExecutable = bootRelativePath?.let { relative ->
                                    val root = extractedRoot.canonicalFile
                                    val candidate = File(root, relative.replace('/', File.separatorChar)).canonicalFile
                                    candidate.takeIf { candidate.toPath().startsWith(root.toPath()) && ConsoleRomAnalyzer.supportsPsxExecutable(candidate) }
                                }
                                val discoveredExecutables = if (extractedRoot.isDirectory) {
                                    extractedRoot.walkTopDown()
                                        .filter { it.isFile && ConsoleRomAnalyzer.supportsPsxExecutable(it) }
                                        .take(16).toList()
                                } else emptyList()
                                val mainExecutable = bootExecutable ?: discoveredExecutables.firstOrNull()
                                val psxExecutables = buildList {
                                    mainExecutable?.let { add(it) }
                                    discoveredExecutables
                                        .filter { candidate ->
                                            mainExecutable == null ||
                                                runCatching { candidate.canonicalFile != mainExecutable.canonicalFile }.getOrDefault(true)
                                        }
                                        .take(7)
                                        .forEach { add(it) }
                                }
                                // Identify the disc before starting any PS2-only scanner.
                                // A PS-X EXE is definitive evidence that this is a PS1 disc.
                                val isPsxDisc = psxExecutables.isNotEmpty()
                                val ps1DiscMarker = File(outputRoot, "ps1-disc-detected.txt")
                                val vuMessage = if (isPsxDisc) {
                                    ps1DiscMarker.writeText(
                                        "PS1 disc detected from extracted PS-X EXE. PS2 VU Micro Mode is disabled for this project.\n",
                                        Charsets.UTF_8
                                    )
                                    "PS2 VU Micro Mode skipped: PS-X EXE detected. This project is using the PS1 R3000A analyzer only."
                                } else {
                                    ps1DiscMarker.delete()
                                    ps2VuEligible.writeText(
                                        "No PS-X EXE was detected. PS2 VU extraction is available for this disc project.\n",
                                        Charsets.UTF_8
                                    )
                                    Ps2VuMicroAnalyzer.scanDirectory(extractedRoot, File(outputRoot, "ps2-vu"))
                                }
                                val psxMessages = psxExecutables.mapIndexed { index, executable ->
                                    val isMainExecutable = mainExecutable != null &&
                                        runCatching { executable.canonicalFile == mainExecutable.canonicalFile }.getOrDefault(false)
                                    val role = if (isMainExecutable && bootExecutable != null) {
                                        "MAIN_EXECUTABLE / SYSTEM.CNF BOOT"
                                    } else if (isMainExecutable) {
                                        "MAIN_EXECUTABLE / FALLBACK DISC EXE (SYSTEM.CNF BOOT NOT FOUND)"
                                    } else {
                                        "DISC_EXECUTABLE / OVERLAY CANDIDATE"
                                    }
                                    ConsoleRomAnalyzer.analyze(
                                        executable,
                                        File(outputRoot, "console-rom/psx-$index"),
                                        sourceRole = role
                                    ) { stage, current, total ->
                                        activity?.runOnUiThread {
                                            analysisMessage = if (total > 0) {
                                                "$stage · $current / $total"
                                            } else stage
                                        }
                                    }
                                }
                                buildString {
                                    appendLine(isoMessage)
                                    appendLine(vuMessage)
                                    psxMessages.forEach { appendLine(it) }
                                }.trim()
                            }

                            extension in setOf("ELF", "SO", "IRX", "PRX", "O") ||
                                (extension == "BIN" && ElfAnalyzer.supports(inputFile)) -> {
                                val elfMessage = ElfAnalyzer.analyze(inputFile, File(outputRoot, "elf"))
                                val vuMessage = Ps2VuMicroAnalyzer.scanFile(inputFile, File(outputRoot, "ps2-vu"))
                                "$elfMessage\n$vuMessage"
                            }

                            extension in setOf("APK", "DEX", "AAB", "APKS", "XAPK", "JAR", "ZIP") ->
                                JadxEngine.decompile(inputFile, outputRoot).message

                            else -> "No matching engine found for .$extension. The original file is still محفوظ."
                        }
                    }
                }
                analysisMessage = resultMessage
                projectRefreshToken++
                projects = withContext(Dispatchers.IO) { readProjects(storagePath) }
                Toast.makeText(context, resultMessage, Toast.LENGTH_LONG).show()
            } catch (error: Exception) {
                analysisMessage = "Analysis failed: ${error.message ?: error.javaClass.simpleName}"
                Toast.makeText(context, analysisMessage, Toast.LENGTH_LONG).show()
            } finally {
                isDecompiling = false
            }
        }
    }


    fun startVuExtract(project: ProjectEntry) {
        if (isDecompiling) return
        scope.launch {
            isDecompiling = true
            analysisMessage = "Scanning VIF MPG uploads and extracting VU microprograms..."
            try {
                val resultMessage = withContext(Dispatchers.IO) {
                    val inputFile = projectInputFile(project)
                    if (inputFile == null) "Analysis failed: the imported input file is missing."
                    else {
                        val outputRoot = File(project.folderPath, "output")
                        val extractedRoot = File(outputRoot, "iso9660/files")
                        when {
                            Iso9660Engine.supports(inputFile) -> {
                                Iso9660Engine.inspectAndExtract(inputFile, File(outputRoot, "iso9660"))
                                val hasPsxExecutable = extractedRoot.takeIf { it.isDirectory }?.walkTopDown()
                                    ?.filter { it.isFile }
                                    ?.take(4096)
                                    ?.any { ConsoleRomAnalyzer.supportsPsxExecutable(it) } == true
                                if (hasPsxExecutable) {
                                    File(outputRoot, "ps1-disc-detected.txt").writeText(
                                        "PS1 disc detected. PS2 VU Micro Mode is not applicable.\n",
                                        Charsets.UTF_8
                                    )
                                    File(outputRoot, "ps2-vu-eligible.txt").delete()
                                    "PS2 VU Micro Mode skipped: PS-X EXE detected. Use the PS1 R3000A analyzer."
                                } else {
                                    File(outputRoot, "ps1-disc-detected.txt").delete()
                                    File(outputRoot, "ps2-vu-eligible.txt").writeText(
                                        "No PS-X EXE was detected in the extracted image.\n",
                                        Charsets.UTF_8
                                    )
                                    Ps2VuMicroAnalyzer.scanDirectory(extractedRoot, File(outputRoot, "ps2-vu"))
                                }
                            }
                            ElfAnalyzer.supports(inputFile) ->
                                Ps2VuMicroAnalyzer.scanFile(inputFile, File(outputRoot, "ps2-vu"))
                            extractedRoot.isDirectory ->
                                Ps2VuMicroAnalyzer.scanDirectory(extractedRoot, File(outputRoot, "ps2-vu"))
                            else -> "Import a PS2 ELF/IRX or inspect a PS2 ISO before extracting VU microcode."
                        }
                    }
                }
                analysisMessage = resultMessage
                projectRefreshToken++
                projects = withContext(Dispatchers.IO) { readProjects(storagePath) }
                Toast.makeText(context, resultMessage, Toast.LENGTH_LONG).show()
            } catch (error: Exception) {
                analysisMessage = "VU extraction failed: ${error.message ?: error.javaClass.simpleName}"
                Toast.makeText(context, analysisMessage, Toast.LENGTH_LONG).show()
            } finally {
                isDecompiling = false
            }
        }
    }


    fun startDisassemble(project: ProjectEntry) {
        if (isDecompiling) return
        scope.launch {
            isDecompiling = true
            analysisMessage = "Capstone is mapping executable ELF segments..."
            try {
                val resultMessage = withContext(Dispatchers.IO) {
                    val inputFile = projectInputFile(project)
                    if (inputFile == null) {
                        "Analysis failed: the imported input file is missing."
                    } else {
                        ElfAnalyzer.disassembleExecutable(
                            inputFile,
                            File(project.folderPath, "output/elf")
                        )
                    }
                }
                analysisMessage = resultMessage
                projectRefreshToken++
                projects = withContext(Dispatchers.IO) { readProjects(storagePath) }
                Toast.makeText(context, resultMessage, Toast.LENGTH_LONG).show()
            } catch (error: Exception) {
                analysisMessage = "Disassembly failed: ${error.message ?: error.javaClass.simpleName}"
                Toast.makeText(context, analysisMessage, Toast.LENGTH_LONG).show()
            } finally {
                isDecompiling = false
            }
        }
    }


    LaunchedEffect(storageReady) {
        if (storageReady) {
            projects = withContext(Dispatchers.IO) { readProjects(storagePath) }
            showPermissionDialog = false
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = Ink) {
        androidx.compose.foundation.layout.Column(modifier = Modifier.fillMaxSize()) {
            Box(modifier = Modifier.weight(1f)) {
                when {
                    selectedProject != null && activeTab == AppTab.PROJECTS -> ProjectDetails(
                        project = selectedProject!!,
                        isDecompiling = isDecompiling,
                        analysisMessage = analysisMessage,
                        refreshToken = projectRefreshToken,
                        onDecompile = { startDecompile(selectedProject!!) },
                        onDisassemble = { startDisassemble(selectedProject!!) },
                        onVuExtract = { startVuExtract(selectedProject!!) },
                        onBack = {
                            selectedProject = null
                            analysisMessage = ""
                        }
                    )
                    activeTab == AppTab.HOME -> HomeScreen(
                        projects = projects,
                        storageReady = storageReady,
                        storagePath = storagePath,
                        importing = isImporting,
                        onImport = ::startImport,
                        onStorage = { showPermissionDialog = true },
                        onProject = { selectedProject = it; activeTab = AppTab.PROJECTS },
                        onProjects = { selectedProject = null; activeTab = AppTab.PROJECTS },
                        onSettings = { activeTab = AppTab.SETTINGS }
                    )
                    activeTab == AppTab.PROJECTS -> ProjectsScreen(
                        projects = projects,
                        onProject = { selectedProject = it }
                    )
                    activeTab == AppTab.TOOLS -> ToolsScreen()
                    else -> SettingsScreen(
                        storageReady = storageReady,
                        storagePath = storagePath,
                        onRequestStorage = { showPermissionDialog = true }
                    )
                }
            }
            BottomNavigation(
                selected = activeTab,
                onSelect = {
                    selectedProject = null
                    activeTab = it
                }
            )
        }
    }

    if (showPermissionDialog) {
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { showPermissionDialog = false },
            containerColor = PanelRaised,
            title = { Text("Set up your workspace", color = White, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    "DecompileKIX needs file access to create and manage your project folder at:\n\n/storage/emulated/0/decompileKIX/FILES/",
                    color = Muted
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showPermissionDialog = false
                    onRequestStorage()
                }) { Text("Grant access", color = Mint) }
            },
            dismissButton = {
                TextButton(onClick = { showPermissionDialog = false }) {
                    Text("Not now", color = Muted)
                }
            }
        )
    }
}

@Composable
private fun HomeScreen(
    projects: List<ProjectEntry>,
    storageReady: Boolean,
    storagePath: String,
    importing: Boolean,
    onImport: () -> Unit,
    onStorage: () -> Unit,
    onProject: (ProjectEntry) -> Unit,
    onProjects: () -> Unit,
    onSettings: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(22.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(Brush.linearGradient(listOf(Mint, Sky))),
                contentAlignment = Alignment.Center
            ) {
                androidx.compose.material3.Icon(Icons.Filled.Code, null, tint = Ink, modifier = Modifier.size(25.dp))
            }
            Spacer(Modifier.width(11.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text("DECOMPILE", color = White, fontSize = 16.sp, fontWeight = FontWeight.ExtraBold, letterSpacing = 1.6.sp)
                Text("KIX  •  REVERSE STUDIO", color = Muted, fontSize = 9.sp, letterSpacing = 1.4.sp)
            }
            IconAction(Icons.Filled.Settings, "Settings", onSettings)
        }

        Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
            Text("REVERSE ENGINEERING WORKSPACE", color = Mint, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.5.sp)
            Text("Explore what\'s\ninside.", color = White, fontSize = 35.sp, lineHeight = 39.sp, fontWeight = FontWeight.ExtraBold)
            Text("Bring a file into your workspace and start inspecting its structure.", color = Muted, fontSize = 14.sp, lineHeight = 21.sp)
        }

        Card(
            shape = RoundedCornerShape(26.dp),
            colors = CardDefaults.cardColors(containerColor = PanelRaised),
            modifier = Modifier.fillMaxWidth()
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Brush.linearGradient(listOf(Color(0xFF183A35), Color(0xFF1B2936), PanelRaised)))
                    .padding(20.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(44.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(Mint.copy(alpha = 0.14f)),
                            contentAlignment = Alignment.Center
                        ) {
                            androidx.compose.material3.Icon(Icons.Filled.UploadFile, null, tint = Mint, modifier = Modifier.size(24.dp))
                        }
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Text("New analysis", color = White, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                            Text("Import a file to create a project", color = Color(0xFFB4C7C7), fontSize = 12.sp)
                        }
                    }
                    Text(
                        "APK  ·  ISO  ·  ELF  ·  EXE  ·  DLL  ·  BIN  ·  ZIP  ·  OTHER",
                        color = Color(0xFFB4C7C7),
                        fontSize = 9.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 0.7.sp
                    )
                    Button(
                        onClick = onImport,
                        enabled = !importing,
                        modifier = Modifier.fillMaxWidth().height(52.dp),
                        shape = RoundedCornerShape(16.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Mint, contentColor = Ink)
                    ) {
                        androidx.compose.material3.Icon(Icons.Filled.UploadFile, null, modifier = Modifier.size(19.dp))
                        Spacer(Modifier.width(9.dp))
                        Text(if (importing) "Importing files..." else "Choose file(s)", fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        if (!storageReady) {
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF332A1D)),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().clickable(onClick = onStorage)
            ) {
                Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
                    androidx.compose.material3.Icon(Icons.Filled.LockOpen, null, tint = Amber)
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text("Storage access is required", color = White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text("Tap to create your FILES workspace", color = Color(0xFFC9B38C), fontSize = 11.sp)
                    }
                    androidx.compose.material3.Icon(Icons.Filled.ChevronRight, null, tint = Amber)
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
            StatCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Filled.FolderOpen,
                value = projects.size.toString(),
                label = "PROJECTS",
                tint = Sky
            )
            StatCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Filled.Storage,
                value = if (storageReady) "READY" else "SETUP",
                label = "WORKSPACE",
                tint = Mint
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(13.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Recent projects", color = White, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                    Text("Your latest imported files", color = Muted, fontSize = 12.sp)
                }
                TextButton(onClick = onProjects) { Text("View all", color = Mint, fontWeight = FontWeight.SemiBold) }
            }
            if (projects.isEmpty()) {
                EmptyProjectsCard()
            } else {
                projects.take(3).forEach { ProjectRow(it, onClick = { onProject(it) }) }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Workspace location", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
            Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(14.dp)) {
                Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                    androidx.compose.material3.Icon(Icons.Filled.FolderOpen, null, tint = Mint, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(10.dp))
                    Text(storagePath, color = White, fontSize = 10.sp, maxLines = 2, modifier = Modifier.weight(1f))
                    if (storageReady) androidx.compose.material3.Icon(Icons.Filled.CheckCircle, null, tint = Mint, modifier = Modifier.size(17.dp))
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun ProjectsScreen(projects: List<ProjectEntry>, onProject: (ProjectEntry) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        PageHeading("Your projects", "Every imported file has its own workspace.")
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("${projects.size} PROJECTS", color = Mint, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.3.sp)
            Spacer(Modifier.weight(1f))
            androidx.compose.material3.Icon(Icons.Filled.Search, null, tint = Muted)
        }
        if (projects.isEmpty()) EmptyProjectsCard()
        else projects.forEach { ProjectRow(it, onClick = { onProject(it) }) }
    }
}

@Composable
private fun ProjectDetails(
    project: ProjectEntry,
    isDecompiling: Boolean,
    analysisMessage: String,
    refreshToken: Int,
    onDecompile: () -> Unit,
    onDisassemble: () -> Unit,
    onVuExtract: () -> Unit,
    onBack: () -> Unit
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var openedFile by remember(project.folderPath) { mutableStateOf<File?>(null) }
    var openedCode by remember(project.folderPath) { mutableStateOf("") }

    var assemblyQuery by remember(project.folderPath) { mutableStateOf("") }
    var assemblyPage by remember(project.folderPath) { mutableStateOf(0) }
    var assemblyPageText by remember(project.folderPath) { mutableStateOf("") }
    var assemblyTotalMatches by remember(project.folderPath) { mutableStateOf(0) }
    var assemblyHasNext by remember(project.folderPath) { mutableStateOf(false) }
    var assemblyLoading by remember(project.folderPath) { mutableStateOf(false) }

    var shareDialogVisible by remember(project.folderPath) { mutableStateOf(false) }
    var shareCandidates by remember(project.folderPath) {
        mutableStateOf<List<AnalysisSharePack.ShareCandidate>>(emptyList())
    }
    var selectedSharePaths by remember(project.folderPath) { mutableStateOf(setOf<String>()) }


    fun loadAssemblyPage(file: File, page: Int, query: String) {
        if (assemblyLoading) return
        scope.launch {
            assemblyLoading = true
            try {
                val result = withContext(Dispatchers.IO) {
                    readAssemblyPage(file, page, query)
                }
                openedFile = file
                openedCode = ""
                assemblyPage = page
                assemblyPageText = result.text
                assemblyTotalMatches = result.totalMatches
                assemblyHasNext = result.hasNext
            } catch (error: Exception) {
                assemblyPageText = "Unable to read Assembly page: ${error.message ?: error.javaClass.simpleName}"
                assemblyTotalMatches = 0
                assemblyHasNext = false
            } finally {
                assemblyLoading = false
            }
        }
    }

    val extension = project.extension.uppercase(Locale.ROOT)
    val importedInput = remember(project.folderPath) { projectInputFile(project) }
    val canDecompile = extension in setOf("APK", "DEX", "AAB", "APKS", "XAPK", "JAR", "ZIP")
    val canAnalyzeIso = extension in setOf("ISO", "IMG", "MDF", "NRG", "CUE") ||
        (extension == "BIN" && importedInput?.let { Iso9660Engine.supports(it) } == true)
    val canAnalyzeElf = extension in setOf("ELF", "SO", "IRX", "PRX", "O") ||
        (extension == "BIN" && importedInput?.let { ElfAnalyzer.supports(it) } == true)
    val canDisassemble = canAnalyzeElf &&
        importedInput?.let { ElfAnalyzer.supportsDisassembly(it) } == true
    val canAnalyzeConsole = importedInput?.let { ConsoleRomAnalyzer.supports(it) } == true
    val isPsxExecutable = importedInput?.let { ConsoleRomAnalyzer.supportsPsxExecutable(it) } == true
    val ps2VuEligible = File(project.folderPath, "output/ps2-vu-eligible.txt").isFile
    val canExtractVuMicro = canAnalyzeElf || (canAnalyzeIso && ps2VuEligible)
    val sourceFiles = remember(project.folderPath, refreshToken) {
        listSourceFiles(File(project.folderPath, "output/jadx/sources"))
    }
    val analysisFiles = remember(project.folderPath, refreshToken) {
        listAnalysisReports(File(project.folderPath, "output"))
    }
    val extractedFiles = remember(project.folderPath, refreshToken) {
        listExtractedFiles(File(project.folderPath, "output/iso9660/files"))
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconAction(Icons.Filled.ArrowBack, "Back", onBack)
            Spacer(Modifier.width(12.dp))
            Text("PROJECT DETAILS", color = Muted, fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.4.sp)
        }
        Box(
            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp))
                .background(Brush.linearGradient(listOf(Color(0xFF193C37), PanelRaised)))
                .padding(22.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Box(Modifier.size(54.dp).clip(RoundedCornerShape(16.dp)).background(Mint.copy(alpha = 0.14f)), contentAlignment = Alignment.Center) {
                    androidx.compose.material3.Icon(Icons.Filled.FilePresent, null, tint = Mint, modifier = Modifier.size(29.dp))
                }
                Text(project.name, color = White, fontSize = 25.sp, fontWeight = FontWeight.ExtraBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text("${project.extension}  •  Imported file", color = Mint, fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
            }
        }
        DetailLine("Original file", project.originalName)
        DetailLine("File size", readableSize(project.size))
        DetailLine("Imported", DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(project.createdAt)))
        DetailLine("Project folder", project.folderPath)

        if (canDecompile) {
            EngineActionCard(
                title = "JADX · DEX to Java",
                description = "Decompile APK / DEX bytecode into approximate Java source and extract readable resources. The original input remains untouched.",
                buttonText = if (sourceFiles.isEmpty()) "Decompile to Java" else "Run decompiler again",
                busyText = "Decompiling...",
                busy = isDecompiling,
                tint = Mint,
                onClick = onDecompile
            )
        }
        if (canAnalyzeIso) {
            EngineActionCard(
                title = "ISO 9660 · Disc inspector",
                description = "Read ISO/BIN/CUE (2048 or 2352-byte sectors), parse SYSTEM.CNF and prioritize the PS1 BOOT executable. For CUE, select its BIN track file(s) together with the sheet.",
                buttonText = "Inspect & extract ISO",
                busyText = "Scanning disc image...",
                busy = isDecompiling,
                tint = Violet,
                onClick = onDecompile
            )
        }
        if (canAnalyzeElf) {
            EngineActionCard(
                title = "ELF · Native analyzer",
                description = "Parse ELF32 / ELF64 headers, architecture, load segments, sections, symbol tables, CRC-32, PS2-style CRC and embedded IRX / console-path references.",
                buttonText = "Analyze ELF file",
                busyText = "Analyzing ELF...",
                busy = isDecompiling,
                tint = Sky,
                onClick = onDecompile
            )
        }
        if (canAnalyzeConsole) {
            EngineActionCard(
                title = if (isPsxExecutable) "PlayStation 1 · PS-X EXE analyzer" else "Nintendo NES · 6502 ROM analyzer",
                description = if (isPsxExecutable) {
                    "Start from PS-X EXE PC0, decode MIPS R3000A/GTE, trace JAL and branch delay slots, detect functions, PsyQ signatures and disc overlay candidates."
                } else {
                    "Parse iNES / NES 2.0 ROMs, trace 6502 code from NMI/RESET/IRQ vectors, track NROM/CNROM/UxROM/MMC1/MMC3/AxROM banks, and export Assembly, function reports and pseudo-C."
                },
                buttonText = if (isPsxExecutable) "Analyze PS-X EXE" else "Analyze NES ROM",
                busyText = "Analyzing console file...",
                busy = isDecompiling,
                tint = Mint,
                onClick = onDecompile
            )
        }
        if (canExtractVuMicro) {
            EngineActionCard(
                title = "PS2 · VU Micro Mode extractor",
                description = "Scan ELF/IRX files or extracted PS2 disc contents for VIF MPG uploads. Export raw 64-bit microprogram binaries and paired Upper/Lower VU Assembly.",
                buttonText = "Extract VU microprograms",
                busyText = "Scanning VIF / VU data...",
                busy = isDecompiling,
                tint = Amber,
                onClick = onVuExtract
            )
        }
        if (canDisassemble) {
            EngineActionCard(
                title = "Capstone · Assembly disassembler",
                description = "Disassemble executable ELF segments into address-labelled Assembly. MIPS ELF files use the MIPS III baseline for PS2 Emotion Engine analysis; unknown R5900 MMI / COP2 words are preserved as .word.",
                buttonText = "Disassemble to Assembly",
                busyText = "Disassembling code...",
                busy = isDecompiling,
                tint = Violet,
                onClick = onDisassemble
            )
        }
        if (!canDecompile && !canAnalyzeIso && !canAnalyzeElf && !canAnalyzeConsole) {
            Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(18.dp)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                    Text("File imported safely", color = White, fontWeight = FontWeight.Bold)
                    Text("There is no analyzer registered for .$extension yet. The original file remains in this project's input folder.", color = Muted, fontSize = 12.sp, lineHeight = 18.sp)
                }
            }
        }
        if (analysisMessage.isNotBlank()) {
            Text(
                analysisMessage,
                color = if (analysisMessage.startsWith("Analysis failed") || analysisMessage.startsWith("JADX failed") || analysisMessage.startsWith("Decompilation failed")) Amber else Mint,
                fontSize = 11.sp,
                lineHeight = 17.sp
            )
        }

        if (analysisFiles.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Analysis reports", color = White, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                        Text("${analysisFiles.size} reports · output/", color = Muted, fontSize = 10.sp)
                    }
                    StatusPill("READY", Mint)
                }
                Button(
                    onClick = {
                        scope.launch {
                            try {
                                val candidates = withContext(Dispatchers.IO) {
                                    AnalysisSharePack.listCandidates(File(project.folderPath))
                                }
                                if (candidates.isEmpty()) {
                                    Toast.makeText(context, "No shareable text files were found. Large files are filtered to keep the ZIP compact.", Toast.LENGTH_LONG).show()
                                } else {
                                    shareCandidates = candidates
                                    selectedSharePaths = candidates.map { it.relativePath }.toSet()
                                    shareDialogVisible = true
                                }
                            } catch (error: Exception) {
                                Toast.makeText(
                                    context,
                                    "Could not list share files: " + (error.message ?: error.javaClass.simpleName),
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = Violet, contentColor = Ink)
                ) {
                    androidx.compose.material3.Icon(Icons.Filled.UploadFile, null)
                    Spacer(Modifier.width(8.dp))
                    Text("Choose files & share compact ZIP")
                }
                analysisFiles.forEach { report ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = Panel),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth().clickable {
                            if (report.extension.lowercase(Locale.ROOT) in setOf("asm", "c", "h")) {
                                assemblyQuery = ""
                                assemblyPage = 0
                                loadAssemblyPage(report, 0, "")
                            } else {
                                scope.launch {
                                    val content = withContext(Dispatchers.IO) {
                                        runCatching { report.readText().take(32000) }
                                            .getOrElse { "Unable to read report: ${it.message}" }
                                    }
                                    openedFile = report
                                    openedCode = content
                                }
                            }
                        }
                    ) {
                        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            androidx.compose.material3.Icon(Icons.Filled.Info, null, tint = Sky, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(report.name, color = White, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                Text(report.parentFile?.name ?: "output", color = Muted, fontSize = 9.sp)
                            }
                            androidx.compose.material3.Icon(Icons.Filled.ChevronRight, null, tint = Muted)
                        }
                    }
                }
            }
        }

        if (extractedFiles.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Extracted disc files", color = White, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                Text("${extractedFiles.size} visible files · output/iso9660/files", color = Muted, fontSize = 10.sp)
                extractedFiles.take(100).forEach { extracted ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                        androidx.compose.material3.Icon(Icons.Filled.FilePresent, null, tint = Violet, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            extracted.relativeTo(File(project.folderPath, "output/iso9660/files")).path,
                            color = Muted,
                            fontSize = 10.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                if (extractedFiles.size > 100) {
                    Text("Showing the first 100 files. All extracted files remain in the project folder.", color = Muted, fontSize = 10.sp)
                }
            }
        }

        if (sourceFiles.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Generated Java sources", color = White, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                        Text("${sourceFiles.size} files · output/jadx/sources", color = Muted, fontSize = 10.sp)
                    }
                    StatusPill("READY", Mint)
                }
                sourceFiles.take(120).forEach { source ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = Panel),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth().clickable {
                            scope.launch {
                                val content = withContext(Dispatchers.IO) {
                                    runCatching {
                                        source.bufferedReader().use { reader ->
                                            val buffer = CharArray(32000)
                                            val count = reader.read(buffer)
                                            if (count <= 0) "" else String(buffer, 0, count)
                                        }
                                    }.getOrElse { "Unable to read source: ${it.message}" }
                                }
                                openedFile = source
                                openedCode = content
                            }
                        }
                    ) {
                        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            androidx.compose.material3.Icon(Icons.Filled.Code, null, tint = Sky, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(source.name, color = White, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(source.relativeTo(File(project.folderPath, "output/jadx/sources")).path, color = Muted, fontSize = 9.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            androidx.compose.material3.Icon(Icons.Filled.ChevronRight, null, tint = Muted)
                        }
                    }
                }
                if (sourceFiles.size > 120) {
                    Text("Showing first 120 files in the app. All files are saved in the output folder.", color = Muted, fontSize = 10.sp)
                }
            }
        }

        if (openedFile != null) {
            Card(colors = CardDefaults.cardColors(containerColor = PanelRaised), shape = RoundedCornerShape(16.dp)) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                when {
                                    openedFile?.extension.equals("asm", ignoreCase = true) -> "ASSEMBLY VIEWER"
                                    openedFile?.extension.equals("c", ignoreCase = true) -> "PSEUDO-C VIEWER"
                                    openedFile?.extension.equals("h", ignoreCase = true) -> "C HEADER VIEWER"
                                    openedFile?.extension.equals("java", ignoreCase = true) -> "SOURCE PREVIEW"
                                    else -> "ANALYSIS PREVIEW"
                                },
                                color = Mint,
                                fontSize = 9.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 1.sp
                            )
                            Text(openedFile?.name ?: "", color = White, fontSize = 12.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        TextButton(onClick = {
                            openedFile = null
                            openedCode = ""
                            assemblyPageText = ""
                        }) { Text("Close", color = Mint) }
                    }

                    if (openedFile?.extension?.lowercase(Locale.ROOT) in setOf("asm", "c", "h")) {
                        OutlinedTextField(
                            value = assemblyQuery,
                            onValueChange = { assemblyQuery = it },
                            modifier = Modifier.fillMaxWidth(),
                            label = { Text("Search address, instruction, register, C expression...") },
                            singleLine = true
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            Button(
                                onClick = { openedFile?.let { loadAssemblyPage(it, 0, assemblyQuery) } },
                                enabled = !assemblyLoading,
                                colors = ButtonDefaults.buttonColors(containerColor = Violet, contentColor = Ink)
                            ) { Text("Find") }
                            Button(
                                onClick = { openedFile?.let { loadAssemblyPage(it, (assemblyPage - 1).coerceAtLeast(0), assemblyQuery) } },
                                enabled = !assemblyLoading && assemblyPage > 0,
                                colors = ButtonDefaults.buttonColors(containerColor = Panel, contentColor = White)
                            ) { Text("Previous") }
                            Button(
                                onClick = { openedFile?.let { loadAssemblyPage(it, assemblyPage + 1, assemblyQuery) } },
                                enabled = !assemblyLoading && assemblyHasNext,
                                colors = ButtonDefaults.buttonColors(containerColor = Panel, contentColor = White)
                            ) { Text("Next") }
                        }
                        Text(
                            if (assemblyQuery.isBlank()) {
                                "Page ${assemblyPage + 1} · ${assemblyTotalMatches} code lines"
                            } else {
                                "Page ${assemblyPage + 1} · ${assemblyTotalMatches} matching lines"
                            },
                            color = Muted,
                            fontSize = 10.sp
                        )
                        if (assemblyLoading) {
                            Text("Reading Assembly page...", color = Mint, fontSize = 11.sp)
                        }
                        Text(
                            assemblyPageText.ifBlank { "No Assembly lines match this search." },
                            color = Color(0xFFD6E1EC),
                            fontSize = 10.sp,
                            lineHeight = 15.sp,
                            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace
                        )
                        Text(
                            "Showing 250 lines per page. Search scans the entire saved disassembly file; the original listing remains unchanged.",
                            color = Muted,
                            fontSize = 9.sp
                        )
                    } else {
                        Text(
                            openedCode,
                            color = Color(0xFFD6E1EC),
                            fontSize = 10.sp,
                            lineHeight = 15.sp,
                            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace
                        )
                        Text("Preview limited to the first 32,000 characters. Full source is stored on disk.", color = Muted, fontSize = 9.sp)
                    }
                }
            }
        }

        Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(18.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    androidx.compose.material3.Icon(Icons.Filled.Info, null, tint = Sky)
                    Spacer(Modifier.width(8.dp))
                    Text("Reverse-engineering note", color = White, fontWeight = FontWeight.Bold)
                }
                Text(
                    "Decompiled Java is an approximation, not the developer's original source. Obfuscation, missing metadata and unsupported instructions can reduce output quality. Native C/C++ libraries are not converted into original source by JADX.",
                    color = Muted,
                    fontSize = 12.sp,
                    lineHeight = 19.sp
                )
            }
        }
    }
    if (shareDialogVisible) {
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { shareDialogVisible = false },
            containerColor = PanelRaised,
            title = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Choose files to share", color = White, fontWeight = FontWeight.Bold)
                    Text("Only selected text files are added. Files over 1.5 MiB are filtered out.", color = Muted, fontSize = 11.sp)
                }
            },
            text = {
                Column(
                    modifier = Modifier.height(420.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        TextButton(onClick = {
                            selectedSharePaths = shareCandidates.map { it.relativePath }.toSet()
                        }) { Text("Select all", color = Mint) }
                        TextButton(onClick = { selectedSharePaths = emptySet() }) {
                            Text("Clear", color = Muted)
                        }
                        Spacer(Modifier.weight(1f))
                        Text(selectedSharePaths.size.toString() + " / " + shareCandidates.size, color = Mint, fontSize = 10.sp)
                    }
                    shareCandidates.forEach { candidate ->
                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            androidx.compose.material3.Checkbox(
                                checked = selectedSharePaths.contains(candidate.relativePath),
                                onCheckedChange = { checked ->
                                    selectedSharePaths = if (checked) {
                                        selectedSharePaths + candidate.relativePath
                                    } else {
                                        selectedSharePaths - candidate.relativePath
                                    }
                                },
                                colors = androidx.compose.material3.CheckboxDefaults.colors(
                                    checkedColor = Mint,
                                    uncheckedColor = Muted,
                                    checkmarkColor = Ink
                                )
                            )
                            Column(Modifier.weight(1f)) {
                                Text(candidate.relativePath, color = White, fontSize = 10.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                Text(readableSize(candidate.sizeBytes), color = Muted, fontSize = 9.sp)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val chosenPaths = selectedSharePaths.toSet()
                    if (chosenPaths.isEmpty()) {
                        Toast.makeText(context, "Select at least one file first.", Toast.LENGTH_SHORT).show()
                    } else {
                        shareDialogVisible = false
                        scope.launch {
                            try {
                                val pack = withContext(Dispatchers.IO) {
                                    AnalysisSharePack.create(File(project.folderPath), chosenPaths)
                                }
                                val uri = FileProvider.getUriForFile(
                                    context,
                                    context.packageName + ".fileprovider",
                                    pack
                                )
                                val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                    type = "application/zip"
                                    putExtra(Intent.EXTRA_STREAM, uri)
                                    clipData = ClipData.newUri(context.contentResolver, pack.name, uri)
                                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                }
                                context.startActivity(Intent.createChooser(sendIntent, "Share selected analysis files"))
                            } catch (error: Exception) {
                                Toast.makeText(
                                    context,
                                    "Share pack failed: " + (error.message ?: error.javaClass.simpleName),
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                        }
                    }
                }) { Text("Create ZIP & share", color = Mint) }
            },
            dismissButton = {
                TextButton(onClick = { shareDialogVisible = false }) { Text("Cancel", color = Muted) }
            }
        )
    }

}

private data class AssemblyPageResult(
    val text: String,
    val totalMatches: Int,
    val hasNext: Boolean
)

private fun readAssemblyPage(
    file: File,
    page: Int,
    query: String,
    pageSize: Int = 250
): AssemblyPageResult {
    require(file.isFile) { "Assembly listing file not found." }
    val safePage = page.coerceAtLeast(0)
    val first = safePage * pageSize
    val lastExclusive = first + pageSize
    val visible = ArrayList<String>(pageSize)
    var matches = 0
    val needle = query.trim()
    file.bufferedReader(Charsets.UTF_8).useLines { lines ->
        lines.forEachIndexed { index, line ->
            if (needle.isEmpty() || line.contains(needle, ignoreCase = true)) {
                if (matches in first until lastExclusive) {
                    visible.add("${index + 1}: $line")
                }
                matches++
            }
        }
    }
    return AssemblyPageResult(
        text = visible.joinToString("\n"),
        totalMatches = matches,
        hasNext = matches > lastExclusive
    )
}

private fun listAnalysisReports(outputRoot: File): List<File> {
    val roots = listOf(
        File(outputRoot, "iso9660"), File(outputRoot, "elf"),
        File(outputRoot, "ps2-vu"), File(outputRoot, "console-rom")
    )
    return roots.flatMap { root ->
        if (!root.isDirectory) emptyList()
        else root.walkTopDown()
            .onEnter { directory ->
                directory.name !in setOf("nes-functions", "nes-asm-parts")
            }
            .filter {
                it.isFile && it.extension.lowercase(Locale.ROOT) in setOf("txt", "asm", "c", "h", "json")
            }.take(100).toList()
    }.take(180)
}

private fun listExtractedFiles(root: File): List<File> {
    if (!root.isDirectory) return emptyList()
    return root.walkTopDown().filter { it.isFile }.take(1000).toList()
}

private fun listSourceFiles(sourceRoot: File): List<File> {
    if (!sourceRoot.isDirectory) return emptyList()
    return sourceRoot.walkTopDown()
        .filter { it.isFile && it.extension.equals("java", ignoreCase = true) }
        .take(5000)
        .toList()
}

@Composable
private fun EngineActionCard(
    title: String,
    description: String,
    buttonText: String,
    busyText: String,
    busy: Boolean,
    tint: Color,
    onClick: () -> Unit
) {
    Card(colors = CardDefaults.cardColors(containerColor = PanelRaised), shape = RoundedCornerShape(18.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                androidx.compose.material3.Icon(Icons.Filled.Build, null, tint = tint)
                Spacer(Modifier.width(8.dp))
                Text(title, color = White, fontWeight = FontWeight.Bold)
                Spacer(Modifier.weight(1f))
                StatusPill("ON DEVICE", tint)
            }
            Text(description, color = Muted, fontSize = 12.sp, lineHeight = 18.sp)
            Button(
                onClick = onClick,
                enabled = !busy,
                modifier = Modifier.fillMaxWidth().height(50.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = tint, contentColor = Ink)
            ) {
                if (busy) {
                    androidx.compose.material3.CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        color = Ink,
                        strokeWidth = 2.dp
                    )
                    Spacer(Modifier.width(9.dp))
                    Text(busyText, fontWeight = FontWeight.Bold)
                } else {
                    androidx.compose.material3.Icon(Icons.Filled.Build, null)
                    Spacer(Modifier.width(9.dp))
                    Text(buttonText, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
private fun ToolsScreen() {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(17.dp)
    ) {
        PageHeading("Analysis tools", "A modular toolbox for different binary formats.")
        ToolCard(Icons.Filled.Android, "APK / DEX", "JADX: Java source and Android resource decompilation", "ACTIVE · ON DEVICE", Mint)
        ToolCard(Icons.Filled.Memory, "PS2 ELF / VU", "R5900 + MMI, VU0 Macro and VIF MPG VU Micro extraction with raw binary exports", "ACTIVE · ON DEVICE", Sky)
        ToolCard(Icons.Filled.DiscFull, "ISO / Disk image", "ISO 9660 tree, PS1 BOOT / PS2 BOOT2 metadata, IRX inventory and extraction", "ACTIVE · ON DEVICE", Violet)
        ToolCard(Icons.Filled.Memory, "Nintendo NES", "iNES / NES 2.0 · 6502 vector-led tracing, mapper-aware PRG banks, function discovery, Assembly and pseudo-C", "ACTIVE · ON DEVICE", Amber)
        ToolCard(Icons.Filled.Code, "PlayStation 1", "PS-X EXE PC0/GP0, MIPS R3000A + GTE, branch delay slots, PsyQ signatures and overlay analysis", "ACTIVE · ON DEVICE", Mint)
        ToolCard(Icons.Filled.Archive, "Archives & data", "ZIP inspection and structured file extraction", "BASIC IMPORT", Amber)
        Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(16.dp)) {
            Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
                androidx.compose.material3.Icon(Icons.Filled.Info, null, tint = Muted)
                Spacer(Modifier.width(10.dp))
                Text("JADX, ISO 9660 and ELF metadata analysis run on-device. The compact Capstone build decodes MIPS III for PS2-oriented ELF files; unsupported R5900 MMI / COP2 encodings are preserved as raw words.", color = Muted, fontSize = 11.sp, lineHeight = 17.sp)
            }
        }
    }
}

@Composable
private fun SettingsScreen(storageReady: Boolean, storagePath: String, onRequestStorage: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        PageHeading("Settings", "Manage your local analysis workspace.")
        Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(18.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    androidx.compose.material3.Icon(Icons.Filled.Storage, null, tint = Mint)
                    Spacer(Modifier.width(9.dp))
                    Text("Workspace storage", color = White, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.weight(1f))
                    StatusPill(if (storageReady) "CONNECTED" else "NEEDS ACCESS", if (storageReady) Mint else Amber)
                }
                Text(storagePath, color = Muted, fontSize = 11.sp, lineHeight = 17.sp)
                Button(
                    onClick = onRequestStorage,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(13.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = PanelRaised, contentColor = White)
                ) {
                    Text(if (storageReady) "Review file access" else "Grant file access")
                }
            }
        }
        Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(18.dp)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("About DecompileKIX", color = White, fontWeight = FontWeight.Bold)
                Text("Version 0.5.0 • Android workspace", color = Muted, fontSize = 12.sp)
                Text("Built for local file inspection and reverse-engineering workflows.", color = Muted, fontSize = 12.sp, lineHeight = 18.sp)
            }
        }
    }
}

@Composable
private fun ToolCard(icon: ImageVector, title: String, subtitle: String, status: String, tint: Color) {
    Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(46.dp).clip(RoundedCornerShape(14.dp)).background(tint.copy(alpha = 0.13f)), contentAlignment = Alignment.Center) {
                androidx.compose.material3.Icon(icon, null, tint = tint, modifier = Modifier.size(24.dp))
            }
            Spacer(Modifier.width(13.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, color = White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                Text(subtitle, color = Muted, fontSize = 11.sp, lineHeight = 16.sp)
                Text(status, color = tint, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
            }
            androidx.compose.material3.Icon(Icons.Filled.ChevronRight, null, tint = Muted)
        }
    }
}

@Composable
private fun PageHeading(title: String, subtitle: String) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, color = White, fontSize = 29.sp, fontWeight = FontWeight.ExtraBold)
        Text(subtitle, color = Muted, fontSize = 13.sp, lineHeight = 19.sp)
    }
}

@Composable
private fun EmptyProjectsCard() {
    Card(
        colors = CardDefaults.cardColors(containerColor = Panel),
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(vertical = 25.dp, horizontal = 18.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Box(Modifier.size(48.dp).clip(CircleShape).background(PanelRaised), contentAlignment = Alignment.Center) {
                androidx.compose.material3.Icon(Icons.Filled.FolderOpen, null, tint = Muted, modifier = Modifier.size(23.dp))
            }
            Text("No projects yet", color = White, fontWeight = FontWeight.Bold)
            Text("Import an APK, ISO or another file to create your first project.", color = Muted, fontSize = 11.sp, lineHeight = 17.sp)
        }
    }
}

@Composable
private fun ProjectRow(project: ProjectEntry, onClick: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Panel),
        shape = RoundedCornerShape(17.dp),
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick)
    ) {
        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(44.dp).clip(RoundedCornerShape(13.dp)).background(Sky.copy(alpha = 0.12f)), contentAlignment = Alignment.Center) {
                androidx.compose.material3.Icon(Icons.Filled.FilePresent, null, tint = Sky, modifier = Modifier.size(22.dp))
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(project.name, color = White, fontWeight = FontWeight.Bold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("${project.extension}  •  ${readableSize(project.size)}", color = Muted, fontSize = 10.sp)
                Text("IMPORTED", color = Mint, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
            }
            androidx.compose.material3.Icon(Icons.Filled.ChevronRight, null, tint = Muted)
        }
    }
}

@Composable
private fun StatCard(modifier: Modifier, icon: ImageVector, value: String, label: String, tint: Color) {
    Card(modifier = modifier, colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(17.dp)) {
        Column(Modifier.padding(15.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
            androidx.compose.material3.Icon(icon, null, tint = tint, modifier = Modifier.size(19.dp))
            Text(value, color = White, fontSize = 20.sp, fontWeight = FontWeight.ExtraBold)
            Text(label, color = Muted, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
        }
    }
}

@Composable
private fun DetailLine(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Text(label.uppercase(Locale.ROOT), color = Muted, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
        Text(value, color = White, fontSize = 12.sp, lineHeight = 18.sp)
        Divider(color = Stroke)
    }
}

@Composable
private fun StatusPill(text: String, tint: Color) {
    Box(Modifier.clip(RoundedCornerShape(50)).background(tint.copy(alpha = 0.13f)).padding(horizontal = 9.dp, vertical = 5.dp)) {
        Text(text, color = tint, fontSize = 8.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.7.sp)
    }
}

@Composable
private fun IconAction(icon: ImageVector, description: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier.size(40.dp).clip(RoundedCornerShape(13.dp)).background(Panel).clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        androidx.compose.material3.Icon(icon, contentDescription = description, tint = White, modifier = Modifier.size(20.dp))
    }
}

@Composable
private fun BottomNavigation(selected: AppTab, onSelect: (AppTab) -> Unit) {
    NavigationBar(containerColor = Panel, contentColor = White, tonalElevation = 0.dp, modifier = Modifier.windowInsetsPadding(WindowInsets.navigationBars)) {
        AppTab.values().forEach { tab ->
            NavigationBarItem(
                selected = selected == tab,
                onClick = { onSelect(tab) },
                icon = { androidx.compose.material3.Icon(tab.icon, contentDescription = tab.label) },
                label = { Text(tab.label, fontSize = 9.sp) },
                colors = NavigationBarItemDefaults.colors(
                    selectedIconColor = Mint,
                    selectedTextColor = Mint,
                    unselectedIconColor = Muted,
                    unselectedTextColor = Muted,
                    indicatorColor = Mint.copy(alpha = 0.12f)
                )
            )
        }
    }
}

private data class ImportSource(
    val uri: Uri,
    val name: String,
    val size: Long
)

private fun importFiles(context: Context, uris: List<Uri>, storagePath: String): ProjectEntry {
    require(uris.isNotEmpty()) { "No files were selected." }
    val sources = uris.distinct().map { uri ->
        val metadata = context.contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
            null,
            null,
            null
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                val name = if (nameIndex >= 0) cursor.getString(nameIndex) else null
                val size = if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) cursor.getLong(sizeIndex) else -1L
                name to size
            } else null
        }
        ImportSource(
            uri,
            metadata?.first?.takeIf { it.isNotBlank() } ?: "imported_file",
            metadata?.second?.coerceAtLeast(0L) ?: 0L
        )
    }
    val primary = sources.firstOrNull { it.name.substringAfterLast('.', "").equals("cue", true) }
        ?: sources.first()
    val originalName = primary.name.replace(Regex("[/\\\\]"), "_")
    val extension = originalName.substringAfterLast('.', "").lowercase(Locale.ROOT)
    val baseName = originalName.substringBeforeLast('.', originalName)
        .replace(Regex("[^A-Za-z0-9._ -]"), "_")
        .trim()
        .take(48)
        .ifBlank { "Project" }

    val root = File(storagePath)
    if (!root.exists() && !root.mkdirs()) error("Could not create workspace folder")
    var projectFolder = File(root, baseName)
    var suffix = 2
    while (projectFolder.exists()) {
        projectFolder = File(root, "$baseName-$suffix")
        suffix++
    }
    val inputFolder = File(projectFolder, "input")
    val outputFolder = File(projectFolder, "output")
    if (!inputFolder.mkdirs() || !outputFolder.mkdirs()) error("Could not create project folders")

    val primaryDestination = File(inputFolder, originalName)
    copyUriToFile(context, primary.uri, primaryDestination)

    // When users multi-select a CUE sheet and its BIN tracks, preserve the paths
    // declared in the CUE so the disc reader can resolve each data-track FILE.
    val cueReferences = if (extension == "cue") {
        Iso9660Engine.cueReferencedFiles(primaryDestination)
    } else emptyList()
    val unusedCueReferences = cueReferences.toMutableList()
    val inputRoot = inputFolder.canonicalFile
    sources.filter { it.uri != primary.uri }.forEachIndexed { index, source ->
        val matchedReference = unusedCueReferences.firstOrNull { reference ->
            File(reference).name.equals(source.name, ignoreCase = true)
        }
        if (matchedReference != null) unusedCueReferences.remove(matchedReference)
        val relativeName = (matchedReference ?: source.name).replace('\\', '/').trimStart('/')
        val safeRelative = relativeName.split('/').filter { it.isNotBlank() && it != "." }
        require(safeRelative.isNotEmpty() && safeRelative.none { it == ".." }) {
            "A selected companion file has an unsafe relative path."
        }
        val destination = File(inputRoot, safeRelative.joinToString(File.separator)).canonicalFile
        require(destination.toPath().startsWith(inputRoot.toPath())) {
            "A selected companion file is outside the project input folder."
        }
        destination.parentFile?.let { if (!it.exists() && !it.mkdirs()) error("Could not create companion-file folder.") }
        val finalDestination = if (destination.exists()) {
            File(destination.parentFile, destination.nameWithoutExtension + "-" + (index + 2) + "." + destination.extension)
        } else destination
        copyUriToFile(context, source.uri, finalDestination)
    }

    val actualSize = primaryDestination.length().takeIf { it > 0L } ?: primary.size
    val projectName = projectFolder.name
    val info = JSONObject()
        .put("name", projectName)
        .put("originalName", originalName)
        .put("extension", extension.ifBlank { "file" })
        .put("size", actualSize)
        .put("createdAt", System.currentTimeMillis())
    File(projectFolder, ".project.json").writeText(info.toString(2))

    return ProjectEntry(
        name = projectName,
        originalName = originalName,
        extension = extension.uppercase(Locale.ROOT).ifBlank { "FILE" },
        size = actualSize,
        createdAt = info.getLong("createdAt"),
        folderPath = projectFolder.absolutePath
    )
}

private fun copyUriToFile(context: Context, uri: Uri, destination: File) {
    destination.parentFile?.let { if (!it.exists() && !it.mkdirs()) error("Could not create import folder.") }
    val input = context.contentResolver.openInputStream(uri) ?: error("Cannot open selected file: $uri")
    input.use { source ->
        FileOutputStream(destination).use { target -> source.copyTo(target) }
    }
}

private fun projectInputFile(project: ProjectEntry): File? {
    val directory = File(project.folderPath, "input")
    val files = directory.listFiles()?.filter { it.isFile }.orEmpty()
    return files.firstOrNull { it.name.equals(project.originalName, ignoreCase = true) }
        ?: files.firstOrNull()
}

private fun readProjects(storagePath: String): List<ProjectEntry> {
    val root = File(storagePath)
    return root.listFiles()?.filter { it.isDirectory }?.mapNotNull { folder ->
        try {
            val infoFile = File(folder, ".project.json")
            if (!infoFile.isFile) return@mapNotNull null
            val info = JSONObject(infoFile.readText())
            ProjectEntry(
                name = info.optString("name", folder.name),
                originalName = info.optString("originalName", "unknown"),
                extension = info.optString("extension", "file").uppercase(Locale.ROOT),
                size = info.optLong("size", 0L),
                createdAt = info.optLong("createdAt", folder.lastModified()),
                folderPath = folder.absolutePath
            )
        } catch (_: Exception) {
            null
        }
    }?.sortedByDescending { it.createdAt } ?: emptyList()
}

private fun readableSize(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val units = listOf("KB", "MB", "GB", "TB")
    var value = bytes.toDouble()
    var unit = "B"
    for (next in units) {
        value /= 1024.0
        unit = next
        if (value < 1024.0) break
    }
    return String.format(Locale.US, "%.1f %s", value, unit)
}
