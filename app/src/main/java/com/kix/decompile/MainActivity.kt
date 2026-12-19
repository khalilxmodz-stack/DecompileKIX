package com.kix.decompile

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Environment
import android.provider.OpenableColumns
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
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
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            if (!storageReady) {
                showPermissionDialog = true
            } else {
                scope.launch {
                    isImporting = true
                    try {
                        val imported = withContext(Dispatchers.IO) {
                            importFile(context, uri, storagePath)
                        }
                        projects = withContext(Dispatchers.IO) { readProjects(storagePath) }
                        selectedProject = imported
                        activeTab = AppTab.PROJECTS
                        Toast.makeText(context, "File added to your workspace", Toast.LENGTH_SHORT).show()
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
            analysisMessage = "JADX is loading the file and preparing decompilation..."
            try {
                val report = withContext(Dispatchers.IO) {
                    val inputDirectory = File(project.folderPath, "input")
                    val inputFile = inputDirectory.listFiles()?.firstOrNull { it.isFile }
                    if (inputFile == null) {
                        DecompileReport(false, "The imported input file is missing.")
                    } else {
                        JadxEngine.decompile(inputFile, File(project.folderPath, "output"))
                    }
                }
                analysisMessage = report.message
                projectRefreshToken++
                projects = withContext(Dispatchers.IO) { readProjects(storagePath) }
                Toast.makeText(context, report.message, Toast.LENGTH_LONG).show()
            } catch (error: Exception) {
                analysisMessage = "Decompilation failed: ${error.message ?: error.javaClass.simpleName}"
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
                        Text(if (importing) "Importing file..." else "Choose a file", fontWeight = FontWeight.Bold)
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
    onBack: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var openedFile by remember(project.folderPath) { mutableStateOf<File?>(null) }
    var openedCode by remember(project.folderPath) { mutableStateOf("") }
    val canDecompile = remember(project.extension) {
        project.extension.uppercase(Locale.ROOT) in setOf("APK", "DEX", "AAB", "APKS", "XAPK", "JAR", "ZIP")
    }
    val sourceFiles = remember(project.folderPath, refreshToken) {
        listSourceFiles(File(project.folderPath, "output/jadx/sources"))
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
            Card(colors = CardDefaults.cardColors(containerColor = PanelRaised), shape = RoundedCornerShape(18.dp)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        androidx.compose.material3.Icon(Icons.Filled.Code, null, tint = Mint)
                        Spacer(Modifier.width(8.dp))
                        Text("JADX · DEX to Java", color = White, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.weight(1f))
                        StatusPill("ON DEVICE", Mint)
                    }
                    Text(
                        "Decompile APK / DEX bytecode into approximate Java source and extract readable resources. Original input remains untouched.",
                        color = Muted,
                        fontSize = 12.sp,
                        lineHeight = 18.sp
                    )
                    Button(
                        onClick = onDecompile,
                        enabled = !isDecompiling,
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Mint, contentColor = Ink)
                    ) {
                        if (isDecompiling) {
                            androidx.compose.material3.CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                color = Ink,
                                strokeWidth = 2.dp
                            )
                            Spacer(Modifier.width(9.dp))
                            Text("Decompiling...", fontWeight = FontWeight.Bold)
                        } else {
                            androidx.compose.material3.Icon(Icons.Filled.Code, null)
                            Spacer(Modifier.width(9.dp))
                            Text(if (sourceFiles.isEmpty()) "Decompile to Java" else "Run decompiler again", fontWeight = FontWeight.Bold)
                        }
                    }
                    if (analysisMessage.isNotBlank()) {
                        Text(analysisMessage, color = if (analysisMessage.startsWith("JADX failed") || analysisMessage.startsWith("Decompilation failed")) Amber else Mint, fontSize = 11.sp, lineHeight = 17.sp)
                    }
                }
            }
        } else {
            Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(18.dp)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                    Text("No decompiler for this format yet", color = White, fontWeight = FontWeight.Bold)
                    Text("This file is stored safely. The current on-device decompiler is for APK, DEX, AAB, APKS, XAPK, JAR and ZIP inputs.", color = Muted, fontSize = 12.sp, lineHeight = 18.sp)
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
                            Text("SOURCE PREVIEW", color = Mint, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
                            Text(openedFile?.name ?: "", color = White, fontSize = 12.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        TextButton(onClick = { openedFile = null; openedCode = "" }) { Text("Close", color = Mint) }
                    }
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
}

private fun listSourceFiles(sourceRoot: File): List<File> {
    if (!sourceRoot.isDirectory) return emptyList()
    return sourceRoot.walkTopDown()
        .filter { it.isFile && it.extension.equals("java", ignoreCase = true) }
        .take(5000)
        .toList()
}

@Composable
private fun ToolsScreen() {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(17.dp)
    ) {
        PageHeading("Analysis tools", "A modular toolbox for different binary formats.")
        ToolCard(Icons.Filled.Android, "APK / DEX", "JADX: Java source and Android resource decompilation", "ACTIVE · ON DEVICE", Mint)
        ToolCard(Icons.Filled.Memory, "ELF / Native", "ELF metadata, symbols and machine-code analysis", "NEXT ENGINE", Sky)
        ToolCard(Icons.Filled.DiscFull, "ISO / Disk image", "ISO 9660 filesystem inspection and extraction", "NEXT ENGINE", Violet)
        ToolCard(Icons.Filled.Archive, "Archives & data", "ZIP inspection and structured file extraction", "BASIC IMPORT", Amber)
        Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(16.dp)) {
            Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
                androidx.compose.material3.Icon(Icons.Filled.Info, null, tint = Muted)
                Spacer(Modifier.width(10.dp))
                Text("JADX runs locally with one worker thread to limit memory use. Native ELF decompilation and ISO filesystem extraction are separate engine tasks.", color = Muted, fontSize = 11.sp, lineHeight = 17.sp)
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
                Text("Version 0.2.0 • Android workspace", color = Muted, fontSize = 12.sp)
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

private fun importFile(context: Context, uri: Uri, storagePath: String): ProjectEntry {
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
    val originalName = metadata?.first?.takeIf { it.isNotBlank() } ?: "imported_file"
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

    val safeFileName = originalName.replace(Regex("[/\\\\]"), "_")
    val destination = File(inputFolder, safeFileName)
    val input = context.contentResolver.openInputStream(uri) ?: error("Cannot open selected file")
    input.use { source ->
        FileOutputStream(destination).use { target -> source.copyTo(target) }
    }

    val createdAt = System.currentTimeMillis()
    val actualSize = destination.length().takeIf { it > 0L } ?: metadata?.second?.coerceAtLeast(0L) ?: 0L
    val projectName = projectFolder.name
    val info = JSONObject()
        .put("name", projectName)
        .put("originalName", originalName)
        .put("extension", extension.ifBlank { "file" })
        .put("size", actualSize)
        .put("createdAt", createdAt)
    File(projectFolder, ".project.json").writeText(info.toString(2))

    return ProjectEntry(
        name = projectName,
        originalName = originalName,
        extension = extension.uppercase(Locale.ROOT).ifBlank { "FILE" },
        size = actualSize,
        createdAt = createdAt,
        folderPath = projectFolder.absolutePath
    )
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
