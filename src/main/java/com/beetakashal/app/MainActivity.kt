package com.beetakashal.app

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.location.Location
import android.location.LocationManager
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

val STORE_CATEGORIES = listOf("الكل", "المطبخ", "التنظيف", "التنظيم", "أخرى")
val PRODUCT_CATEGORIES = listOf("المطبخ", "التنظيف", "التنظيم", "أخرى")
val ORDER_STATUS_FILTERS = listOf("الكل", "جديد", "قيد التجهيز", "تم التسليم")

data class Product(
    val id: Int,
    val name: String,
    val priceEgp: Double,
    val stock: Int,
    val category: String = "أخرى",
    val imagePath: String? = null
)

data class CartItem(
    val product: Product,
    val quantity: Int
)

data class Order(
    val id: Int,
    val customerName: String,
    val phone: String,
    val addressPin: String,
    val paymentMethod: String, // "الدفع عند الاستلام" أو "فيزا"
    val totalEgp: Double,
    val itemsSummary: String = "",
    val status: String = "جديد"
)

fun extractGpsUri(addressPin: String): Uri? {
    val clean = addressPin.removePrefix("GPS:").trim()
    val parts = clean.split(",")
    if (parts.size != 2) return null
    val lat = parts[0].trim().toDoubleOrNull() ?: return null
    val lng = parts[1].trim().toDoubleOrNull() ?: return null
    if (lat !in -90.0..90.0 || lng !in -180.0..180.0) return null
    return Uri.parse("geo:$lat,$lng?q=$lat,$lng(موقع+العميل)")
}

@SuppressLint("MissingPermission")
fun readCurrentGpsLocationText(context: Context): String? {
    val fineGranted = ContextCompat.checkSelfPermission(
        context,
        Manifest.permission.ACCESS_FINE_LOCATION
    ) == PackageManager.PERMISSION_GRANTED
    val coarseGranted = ContextCompat.checkSelfPermission(
        context,
        Manifest.permission.ACCESS_COARSE_LOCATION
    ) == PackageManager.PERMISSION_GRANTED

    if (!fineGranted && !coarseGranted) return null

    val locationManager = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return null
    val providers = listOf(
        LocationManager.GPS_PROVIDER,
        LocationManager.NETWORK_PROVIDER,
        LocationManager.PASSIVE_PROVIDER
    )

    var bestLocation: Location? = null
    for (provider in providers) {
        val loc = try {
            locationManager.getLastKnownLocation(provider)
        } catch (_: Exception) {
            null
        }
        if (loc != null) {
            if (bestLocation == null || loc.accuracy < bestLocation.accuracy) {
                bestLocation = loc
            }
        }
    }

    return bestLocation?.let {
        val lat = String.format(Locale.US, "%.6f", it.latitude)
        val lng = String.format(Locale.US, "%.6f", it.longitude)
        "GPS: $lat, $lng"
    }
}

class OwnerSecurityManager(context: Context) {
    private val prefs = context.getSharedPreferences("beetak_ashal_owner_sec", Context.MODE_PRIVATE)

    init {
        if (!prefs.contains("pin_hash") || !prefs.contains("pin_salt")) {
            setNewOwnerPin("2026")
        }
    }

    private fun generateSaltHex(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun hashPin(pin: String, saltHex: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val input = "$saltHex:$pin".toByteArray(Charsets.UTF_8)
        return digest.digest(input).joinToString("") { "%02x".format(it) }
    }

    fun setNewOwnerPin(newPin: String) {
        val salt = generateSaltHex()
        val hash = hashPin(newPin.trim(), salt)
        prefs.edit()
            .putString("pin_salt", salt)
            .putString("pin_hash", hash)
            .putInt("failed_attempts", 0)
            .putLong("lock_until_ms", 0L)
            .apply()
    }

    fun remainingLockSeconds(): Long {
        val lockUntil = prefs.getLong("lock_until_ms", 0L)
        val diffMs = lockUntil - System.currentTimeMillis()
        return if (diffMs > 0L) (diffMs / 1000L) + 1L else 0L
    }

    fun verifyPin(candidatePin: String): Boolean {
        if (remainingLockSeconds() > 0L) return false
        val salt = prefs.getString("pin_salt", null) ?: return false
        val expectedHash = prefs.getString("pin_hash", null) ?: return false
        val actualHash = hashPin(candidatePin.trim(), salt)

        return if (actualHash == expectedHash) {
            prefs.edit()
                .putInt("failed_attempts", 0)
                .putLong("lock_until_ms", 0L)
                .apply()
            true
        } else {
            val nextAttempts = prefs.getInt("failed_attempts", 0) + 1
            if (nextAttempts >= 3) {
                prefs.edit()
                    .putInt("failed_attempts", 0)
                    .putLong("lock_until_ms", System.currentTimeMillis() + 30_000L)
                    .apply()
            } else {
                prefs.edit().putInt("failed_attempts", nextAttempts).apply()
            }
            false
        }
    }
}

class LocalStoreStorage(private val context: Context) {
    private val prefs = context.getSharedPreferences("beetak_ashal_local_db", Context.MODE_PRIVATE)

    fun copyPickedImageToAppStorage(sourceUri: Uri): String? {
        return try {
            val imagesDir = File(context.filesDir, "product_images").apply { mkdirs() }
            val outFile = File(imagesDir, "prod_${System.currentTimeMillis()}.jpg")
            context.contentResolver.openInputStream(sourceUri)?.use { input ->
                FileOutputStream(outFile).use { output ->
                    input.copyTo(output)
                }
            }
            if (outFile.exists() && outFile.length() > 0L) outFile.absolutePath else null
        } catch (_: Exception) {
            null
        }
    }

    private fun productsToJsonArray(products: List<Product>): JSONArray {
        val arr = JSONArray()
        products.forEach { p ->
            val obj = JSONObject().apply {
                put("id", p.id)
                put("name", p.name)
                put("priceEgp", p.priceEgp)
                put("stock", p.stock)
                put("category", p.category)
                put("imagePath", p.imagePath ?: JSONObject.NULL)
            }
            arr.put(obj)
        }
        return arr
    }

    private fun productsFromJsonArray(arr: JSONArray): List<Product> {
        return (0 until arr.length()).map { i ->
            val obj = arr.getJSONObject(i)
            val imgVal = if (obj.isNull("imagePath")) null else obj.optString("imagePath", null)
            val validImagePath = if (!imgVal.isNullOrBlank() && File(imgVal).exists()) imgVal else null
            Product(
                id = obj.getInt("id"),
                name = obj.getString("name"),
                priceEgp = obj.getDouble("priceEgp"),
                stock = obj.getInt("stock"),
                category = obj.optString("category", "أخرى"),
                imagePath = validImagePath
            )
        }
    }

    private fun ordersToJsonArray(orders: List<Order>): JSONArray {
        val arr = JSONArray()
        orders.forEach { o ->
            val obj = JSONObject().apply {
                put("id", o.id)
                put("customerName", o.customerName)
                put("phone", o.phone)
                put("addressPin", o.addressPin)
                put("paymentMethod", o.paymentMethod)
                put("totalEgp", o.totalEgp)
                put("itemsSummary", o.itemsSummary)
                put("status", o.status)
            }
            arr.put(obj)
        }
        return arr
    }

    private fun ordersFromJsonArray(arr: JSONArray): List<Order> {
        return (0 until arr.length()).map { i ->
            val obj = arr.getJSONObject(i)
            Order(
                id = obj.getInt("id"),
                customerName = obj.getString("customerName"),
                phone = obj.getString("phone"),
                addressPin = obj.getString("addressPin"),
                paymentMethod = obj.getString("paymentMethod"),
                totalEgp = obj.getDouble("totalEgp"),
                itemsSummary = obj.optString("itemsSummary", ""),
                status = obj.optString("status", "جديد")
            )
        }
    }

    fun saveProducts(products: List<Product>) {
        prefs.edit().putString("products_json", productsToJsonArray(products).toString()).apply()
    }

    fun loadProducts(): List<Product> {
        val raw = prefs.getString("products_json", null)
        if (raw.isNullOrBlank()) {
            val defaultProducts = listOf(
                Product(1, "طقم منظمات مطبخ بلاستيك", 280.0, 15, "المطبخ", null),
                Product(2, "ممسحة أرضيات بعصارة", 450.0, 10, "التنظيف", null),
                Product(3, "سلة غسيل قابلة للطي", 320.0, 8, "التنظيم", null)
            )
            saveProducts(defaultProducts)
            return defaultProducts
        }
        return try {
            productsFromJsonArray(JSONArray(raw))
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun saveOrders(orders: List<Order>) {
        prefs.edit().putString("orders_json", ordersToJsonArray(orders).toString()).apply()
    }

    fun loadOrders(): List<Order> {
        val raw = prefs.getString("orders_json", null) ?: return emptyList()
        return try {
            ordersFromJsonArray(JSONArray(raw))
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun buildBackupJson(products: List<Product>, orders: List<Order>): String {
        val root = JSONObject().apply {
            put("app", "بيتك أسهل")
            put("backupVersion", 2)
            put("exportedAt", System.currentTimeMillis())
            put("products", productsToJsonArray(products))
            put("orders", ordersToJsonArray(orders))
        }
        return root.toString(2)
    }

    fun writeBackupToUri(targetUri: Uri, products: List<Product>, orders: List<Order>): Boolean {
        return try {
            val json = buildBackupJson(products, orders)
            context.contentResolver.openOutputStream(targetUri)?.use { out ->
                out.write(json.toByteArray(Charsets.UTF_8))
                out.flush()
            } ?: return false
            true
        } catch (_: Exception) {
            false
        }
    }

    fun restoreBackupFromUri(sourceUri: Uri): Pair<List<Product>, List<Order>>? {
        return try {
            val raw = context.contentResolver.openInputStream(sourceUri)?.use { input ->
                input.bufferedReader(Charsets.UTF_8).readText()
            } ?: return null

            val root = JSONObject(raw)
            if (!root.has("products") || !root.has("orders")) return null

            val restoredProducts = productsFromJsonArray(root.getJSONArray("products"))
            val restoredOrders = ordersFromJsonArray(root.getJSONArray("orders"))

            saveProducts(restoredProducts)
            saveOrders(restoredOrders)
            Pair(restoredProducts, restoredOrders)
        } catch (_: Exception) {
            null
        }
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val brandColors = lightColorScheme(
                primary = Color(0xFF0F6B5B),
                onPrimary = Color.White,
                primaryContainer = Color(0xFFD6F3EC),
                onPrimaryContainer = Color(0xFF042922),
                secondary = Color(0xFFD97706),
                background = Color(0xFFF7F8F7),
                surface = Color.White
            )
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                MaterialTheme(colorScheme = brandColors) {
                    BeetakAshalApp()
                }
            }
        }
    }
}

@Composable
fun rememberSavedProductImage(imagePath: String?): ImageBitmap? {
    return remember(imagePath) {
        if (imagePath.isNullOrBlank()) return@remember null
        try {
            val file = File(imagePath)
            if (!file.exists()) return@remember null
            BitmapFactory.decodeFile(file.absolutePath)?.asImageBitmap()
        } catch (_: Exception) {
            null
        }
    }
}

@Composable
fun ProductThumbnail(
    imagePath: String?,
    contentDescription: String,
    modifier: Modifier = Modifier
) {
    val bitmap = rememberSavedProductImage(imagePath)
    if (bitmap != null) {
        Image(
            bitmap = bitmap,
            contentDescription = contentDescription,
            contentScale = ContentScale.Crop,
            modifier = modifier
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.primaryContainer)
        )
    } else {
        Box(
            modifier = modifier
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.primaryContainer),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = "منتج",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}

@Composable
fun BeetakAshalApp() {
    val context = LocalContext.current
    val storage = remember { LocalStoreStorage(context) }
    val security = remember { OwnerSecurityManager(context) }

    var isOwnerMode by remember { mutableStateOf(false) }
    var showOwnerLogin by remember { mutableStateOf(false) }
    var ownerPin by remember { mutableStateOf("") }
    var loginErrorText by remember { mutableStateOf<String?>(null) }

    var products by remember { mutableStateOf(storage.loadProducts()) }
    var orders by remember { mutableStateOf(storage.loadOrders()) }
    var cart by remember { mutableStateOf<List<CartItem>>(emptyList()) }
    var selectedTab by remember { mutableStateOf(0) } // 0: المتجر، 1: السلة، 2: لوحة المالك
    var bannerMessage by remember { mutableStateOf<String?>(null) }

    fun updateProductsAndSave(updated: List<Product>, msg: String? = null) {
        products = updated
        storage.saveProducts(updated)
        if (msg != null) bannerMessage = msg
    }

    fun updateOrdersAndSave(updated: List<Order>, msg: String? = null) {
        orders = updated
        storage.saveOrders(updated)
        if (msg != null) bannerMessage = msg
    }

    fun adjustCartQuantity(productId: Int, delta: Int) {
        val latestProduct = products.find { it.id == productId }
        cart = cart.mapNotNull { item ->
            if (item.product.id != productId) {
                item
            } else {
                val maxAllowed = latestProduct?.stock ?: item.product.stock
                val targetQty = item.quantity + delta
                when {
                    targetQty <= 0 -> null
                    targetQty > maxAllowed -> {
                        bannerMessage = "الحد الأقصى المتاح من "${item.product.name}" هو $maxAllowed"
                        item.copy(quantity = maxAllowed, product = latestProduct ?: item.product)
                    }
                    else -> item.copy(quantity = targetQty, product = latestProduct ?: item.product)
                }
            }
        }
    }

    fun removeFromCart(productId: Int) {
        val removedName = cart.find { it.product.id == productId }?.product?.name
        cart = cart.filterNot { it.product.id == productId }
        if (removedName != null) {
            bannerMessage = "تم حذف "$removedName" من السلة"
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Surface(
                color = MaterialTheme.colorScheme.primary,
                tonalElevation = 2.dp
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .statusBarsPadding()
                        .padding(horizontal = 16.dp, vertical = 14.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column {
                            Text(
                                text = "بيتك أسهل",
                                style = MaterialTheme.typography.headlineSmall,
                                color = MaterialTheme.colorScheme.onPrimary,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "أدوات ومستلزمات منزلية • الأسعار بالجنيه",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimary.copy(alpha = 0.85f)
                            )
                        }
                        if (isOwnerMode) {
                            Surface(
                                shape = RoundedCornerShape(20.dp),
                                color = MaterialTheme.colorScheme.secondary
                            ) {
                                Text(
                                    text = "وضع المالك",
                                    color = Color.White,
                                    style = MaterialTheme.typography.labelMedium,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                )
                            }
                        }
                    }
                }
            }
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Text("🛍️") },
                    label = { Text("المتجر") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Text("🛒") },
                    label = { Text("السلة (${cart.sumOf { it.quantity }})") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = {
                        if (isOwnerMode) {
                            selectedTab = 2
                        } else {
                            showOwnerLogin = true
                        }
                    },
                    icon = { Text("🔐") },
                    label = { Text("إدارة المالك") }
                )
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(14.dp)
        ) {
            bannerMessage?.let { msg ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 10.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { bannerMessage = null }) {
                            Text("إغلاق")
                        }
                    }
                }
            }

            if (showOwnerLogin && !isOwnerMode) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 12.dp)
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "تسجيل دخول المالك",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        OutlinedTextField(
                            value = ownerPin,
                            onValueChange = {
                                ownerPin = it
                                loginErrorText = null
                            },
                            label = { Text("أدخل رمز دخول المالك (4 أرقام أو أكثر)") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        loginErrorText?.let { err ->
                            Text(
                                text = err,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = {
                                val lockSec = security.remainingLockSeconds()
                                if (lockSec > 0L) {
                                    loginErrorText = "تم قفل الدخول مؤقتاً. انتظر $lockSec ثانية."
                                } else if (security.verifyPin(ownerPin)) {
                                    isOwnerMode = true
                                    showOwnerLogin = false
                                    ownerPin = ""
                                    loginErrorText = null
                                    selectedTab = 2
                                    bannerMessage = "تم تفعيل صلاحيات المالك الكاملة"
                                } else {
                                    val afterSec = security.remainingLockSeconds()
                                    loginErrorText = if (afterSec > 0L) {
                                        "محاولات خاطئة متكررة. تم القفل لمدة $afterSec ثانية."
                                    } else {
                                        "رمز المالك غير صحيح"
                                    }
                                }
                            }) {
                                Text("دخول")
                            }
                            OutlinedButton(onClick = {
                                showOwnerLogin = false
                                ownerPin = ""
                                loginErrorText = null
                            }) {
                                Text("إلغاء")
                            }
                        }
                    }
                }
            }

            when (selectedTab) {
                0 -> StoreScreen(
                    products = products,
                    onAddToCart = { product ->
                        if (product.stock <= 0) return@StoreScreen
                        val existing = cart.find { it.product.id == product.id }
                        val currentQty = existing?.quantity ?: 0
                        if (currentQty < product.stock) {
                            cart = if (existing != null) {
                                cart.map {
                                    if (it.product.id == product.id) it.copy(quantity = it.quantity + 1) else it
                                }
                            } else {
                                cart + CartItem(product, 1)
                            }
                            bannerMessage = "تمت إضافة "${product.name}" إلى السلة"
                        } else {
                            bannerMessage = "وصلت للحد الأقصى المتاح من "${product.name}""
                        }
                    }
                )

                1 -> CartCheckoutScreen(
                    cart = cart,
                    onIncreaseQty = { id -> adjustCartQuantity(id, 1) },
                    onDecreaseQty = { id -> adjustCartQuantity(id, -1) },
                    onRemoveItem = { id -> removeFromCart(id) },
                    onShowMessage = { msg -> bannerMessage = msg },
                    onOrderPlaced = { newOrder ->
                        val updatedProducts = products.map { prod ->
                            val orderedItem = cart.find { it.product.id == prod.id }
                            if (orderedItem != null) {
                                prod.copy(stock = (prod.stock - orderedItem.quantity).coerceAtLeast(0))
                            } else {
                                prod
                            }
                        }
                        updateProductsAndSave(updatedProducts)
                        updateOrdersAndSave(
                            orders + newOrder,
                            "تم تأكيد الطلب #${newOrder.id} وتحديث المخزون تلقائياً"
                        )
                        cart = emptyList()
                        selectedTab = 0
                    }
                )

                2 -> {
                    if (!isOwnerMode) {
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("صلاحية المالك مطلوبة للوصول إلى لوحة التحكم.")
                                Button(onClick = { showOwnerLogin = true }) {
                                    Text("إدخال رمز المالك")
                                }
                            }
                        }
                    } else {
                        OwnerDashboardScreen(
                            products = products,
                            orders = orders,
                            onChangeOwnerPin = { newPin ->
                                security.setNewOwnerPin(newPin)
                                bannerMessage = "تم تحديث رمز دخول المالك وتأمينه بنجاح"
                            },
                            onExportBackupToUri = { targetUri ->
                                val ok = storage.writeBackupToUri(targetUri, products, orders)
                                bannerMessage = if (ok) {
                                    "تم تصدير وحفظ النسخة الاحتياطية بنجاح"
                                } else {
                                    "تعذر حفظ ملف النسخة الاحتياطية"
                                }
                            },
                            onShareBackupText = {
                                val backupJson = storage.buildBackupJson(products, orders)
                                val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                    type = "application/json"
                                    putExtra(Intent.EXTRA_SUBJECT, "نسخة احتياطية - متجر بيتك أسهل")
                                    putExtra(Intent.EXTRA_TEXT, backupJson)
                                }
                                context.startActivity(Intent.createChooser(sendIntent, "مشاركة النسخة الاحتياطية"))
                            },
                            onRestoreBackupFromUri = { sourceUri ->
                                val restored = storage.restoreBackupFromUri(sourceUri)
                                if (restored != null) {
                                    products = restored.first
                                    orders = restored.second
                                    cart = emptyList()
                                    bannerMessage = "تمت استعادة ${restored.first.size} منتج و ${restored.second.size} طلب بنجاح"
                                } else {
                                    bannerMessage = "ملف النسخة الاحتياطية غير صالح أو تعذرت قراءته"
                                }
                            },
                            onOpenMapLocation = { mapUri ->
                                val mapIntent = Intent(Intent.ACTION_VIEW, mapUri)
                                try {
                                    context.startActivity(mapIntent)
                                } catch (_: Exception) {
                                    bannerMessage = "تعذر فتح تطبيق الخرائط على هذا الجهاز"
                                }
                            },
                            onShowMessage = { msg -> bannerMessage = msg },
                            onPickAndSaveImage = { uri ->
                                storage.copyPickedImageToAppStorage(uri)
                            },
                            onAddProduct = { name, price, stock, category, imagePath ->
                                val nextId = (products.maxOfOrNull { it.id } ?: 0) + 1
                                updateProductsAndSave(
                                    products + Product(nextId, name, price, stock, category, imagePath),
                                    "تمت إضافة المنتج "$name" وحفظه على الهاتف"
                                )
                            },
                            onUpdateProduct = { id, newPrice, newStock, newCategory ->
                                updateProductsAndSave(
                                    products.map {
                                        if (it.id == id) it.copy(priceEgp = newPrice, stock = newStock, category = newCategory) else it
                                    },
                                    "تم تحديث بيانات المنتج وحفظها"
                                )
                            },
                            onDeleteProduct = { product ->
                                if (!product.imagePath.isNullOrBlank()) {
                                    try { File(product.imagePath).delete() } catch (_: Exception) {}
                                }
                                cart = cart.filterNot { it.product.id == product.id }
                                updateProductsAndSave(
                                    products.filterNot { it.id == product.id },
                                    "تم حذف المنتج "${product.name}""
                                )
                            },
                            onUpdateOrderStatus = { orderId, newStatus ->
                                updateOrdersAndSave(
                                    orders.map { if (it.id == orderId) it.copy(status = newStatus) else it },
                                    "تم تحديث حالة الطلب #$orderId إلى: $newStatus"
                                )
                            },
                            onLogoutOwner = {
                                isOwnerMode = false
                                ownerPin = ""
                                selectedTab = 0
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun StoreScreen(
    products: List<Product>,
    onAddToCart: (Product) -> Unit
) {
    var searchQuery by remember { mutableStateOf("") }
    var selectedCategory by remember { mutableStateOf("الكل") }

    val filteredProducts = remember(products, searchQuery, selectedCategory) {
        products.filter { product ->
            val matchesCategory = selectedCategory == "الكل" || product.category == selectedCategory
            val matchesQuery = searchQuery.isBlank() ||
                product.name.contains(searchQuery.trim(), ignoreCase = true) ||
                product.category.contains(searchQuery.trim(), ignoreCase = true)
            matchesCategory && matchesQuery
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
        OutlinedTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            label = { Text("ابحث عن منتج منزلي...") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
        ) {
            STORE_CATEGORIES.forEach { category ->
                FilterChip(
                    selected = selectedCategory == category,
                    onClick = { selectedCategory = category },
                    label = { Text(category) }
                )
            }
        }

        if (filteredProducts.isEmpty()) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "لا توجد منتجات مطابقة للبحث أو التصنيف المحدد.",
                    modifier = Modifier.padding(16.dp)
                )
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxSize()) {
                items(filteredProducts, key = { it.id }) { product ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            ProductThumbnail(
                                imagePath = product.imagePath,
                                contentDescription = product.name,
                                modifier = Modifier.size(84.dp)
                            )
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = product.name,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = "التصنيف: ${product.category}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.secondary
                                )
                                Text(
                                    text = "${product.priceEgp} جنيه",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.primary,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = if (product.stock > 0) "المتاح في المخزون: ${product.stock}" else "نفدت الكمية",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (product.stock > 0) Color(0xFF374151) else MaterialTheme.colorScheme.error
                                )
                                Button(
                                    onClick = { onAddToCart(product) },
                                    enabled = product.stock > 0,
                                    modifier = Modifier.padding(top = 4.dp)
                                ) {
                                    Text(if (product.stock > 0) "أضف إلى السلة" else "غير متاح")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun CartCheckoutScreen(
    cart: List<CartItem>,
    onIncreaseQty: (Int) -> Unit,
    onDecreaseQty: (Int) -> Unit,
    onRemoveItem: (Int) -> Unit,
    onShowMessage: (String) -> Unit,
    onOrderPlaced: (Order) -> Unit
) {
    val context = LocalContext.current
    var customerName by remember { mutableStateOf("") }
    var phone by remember { mutableStateOf("") }
    var addressPin by remember { mutableStateOf("") }
    var paymentMethod by remember { mutableStateOf("الدفع عند الاستلام") }

    val totalEgp = cart.sumOf { it.product.priceEgp * it.quantity }
    val itemsSummaryText = cart.joinToString(" | ") { "${it.product.name} × ${it.quantity}" }

    val locationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val granted = grants[Manifest.permission.ACCESS_FINE_LOCATION] == true ||
            grants[Manifest.permission.ACCESS_COARSE_LOCATION] == true
        if (granted) {
            val gpsText = readCurrentGpsLocationText(context)
            if (gpsText != null) {
                addressPin = gpsText
                onShowMessage("تم التقاط موقع GPS بنجاح")
            } else {
                onShowMessage("تأكد من تفعيل خدمة الموقع (GPS) على الهاتف ثم أعد المحاولة")
            }
        } else {
            onShowMessage("لم يتم منح إذن الموقع. يمكنك كتابة العنوان يدوياً.")
        }
    }

    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(10.dp),
        modifier = Modifier.fillMaxSize()
    ) {
        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "محتويات السلة",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    if (cart.isEmpty()) {
                        Text("السلة فارغة حالياً. أضف منتجات من شاشة المتجر.")
                    } else {
                        cart.forEach { item ->
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(MaterialTheme.colorScheme.background)
                                    .padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(item.product.name, fontWeight = FontWeight.Bold)
                                        Text(
                                            text = "${item.product.priceEgp} جنيه للقطعة • المجموع: ${item.product.priceEgp * item.quantity} جنيه",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                    TextButton(onClick = { onRemoveItem(item.product.id) }) {
                                        Text("حذف", color = MaterialTheme.colorScheme.error)
                                    }
                                }

                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    OutlinedButton(
                                        onClick = { onDecreaseQty(item.product.id) },
                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)
                                    ) {
                                        Text("-", fontWeight = FontWeight.Bold)
                                    }
                                    Text(
                                        text = "الكمية: ${item.quantity}",
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    OutlinedButton(
                                        onClick = { onIncreaseQty(item.product.id) },
                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)
                                    ) {
                                        Text("+", fontWeight = FontWeight.Bold)
                                    }
                                }
                            }
                        }
                        HorizontalDivider()
                        Text(
                            text = "الإجمالي: $totalEgp جنيه",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }

        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "بيانات التوصيل والدفع",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    OutlinedTextField(
                        value = customerName,
                        onValueChange = { customerName = it },
                        label = { Text("اسم العميل") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = phone,
                        onValueChange = { phone = it },
                        label = { Text("رقم الهاتف") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = addressPin,
                        onValueChange = { addressPin = it },
                        label = { Text("العنوان أو موقع GPS") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedButton(
                        onClick = {
                            val existingGps = readCurrentGpsLocationText(context)
                            if (existingGps != null) {
                                addressPin = existingGps
                                onShowMessage("تم التقاط موقع GPS بنجاح")
                            } else {
                                locationPermissionLauncher.launch(
                                    arrayOf(
                                        Manifest.permission.ACCESS_FINE_LOCATION,
                                        Manifest.permission.ACCESS_COARSE_LOCATION
                                    )
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("📍 تحديد موقعي عبر GPS")
                    }

                    Text("طريقة الدفع:", style = MaterialTheme.typography.titleSmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = paymentMethod == "الدفع عند الاستلام",
                            onClick = { paymentMethod = "الدفع عند الاستلام" },
                            label = { Text("الدفع عند الاستلام") }
                        )
                        FilterChip(
                            selected = paymentMethod == "فيزا",
                            onClick = { paymentMethod = "فيزا" },
                            label = { Text("فيزا") }
                        )
                    }

                    Button(
                        onClick = {
                            if (cart.isNotEmpty() && customerName.isNotBlank() && phone.isNotBlank()) {
                                onOrderPlaced(
                                    Order(
                                        id = (1000..9999).random(),
                                        customerName = customerName.trim(),
                                        phone = phone.trim(),
                                        addressPin = addressPin.trim().ifBlank { "لم يتم تحديد موقع" },
                                        paymentMethod = paymentMethod,
                                        totalEgp = totalEgp,
                                        itemsSummary = itemsSummaryText
                                    )
                                )
                            }
                        },
                        enabled = cart.isNotEmpty() && customerName.isNotBlank() && phone.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("تأكيد الطلب ($paymentMethod)")
                    }
                }
            }
        }
    }
}

@Composable
fun OwnerDashboardScreen(
    products: List<Product>,
    orders: List<Order>,
    onChangeOwnerPin: (String) -> Unit,
    onExportBackupToUri: (Uri) -> Unit,
    onShareBackupText: () -> Unit,
    onRestoreBackupFromUri: (Uri) -> Unit,
    onOpenMapLocation: (Uri) -> Unit,
    onShowMessage: (String) -> Unit,
    onPickAndSaveImage: (Uri) -> String?,
    onAddProduct: (String, Double, Int, String, String?) -> Unit,
    onUpdateProduct: (Int, Double, Int, String) -> Unit,
    onDeleteProduct: (Product) -> Unit,
    onUpdateOrderStatus: (Int, String) -> Unit,
    onLogoutOwner: () -> Unit
) {
    var newPinInput by remember { mutableStateOf("") }
    var confirmPinInput by remember { mutableStateOf("") }
    var pinFeedback by remember { mutableStateOf<String?>(null) }

    var newName by remember { mutableStateOf("") }
    var newPrice by remember { mutableStateOf("") }
    var newStock by remember { mutableStateOf("") }
    var newCategory by remember { mutableStateOf("المطبخ") }
    var pickedImagePath by remember { mutableStateOf<String?>(null) }
    var selectedOrderFilter by remember { mutableStateOf("الكل") }

    val totalSalesEgp = remember(orders) { orders.sumOf { it.totalEgp } }
    val deliveredSalesEgp = remember(orders) {
        orders.filter { it.status == "تم التسليم" }.sumOf { it.totalEgp }
    }
    val deliveredCount = remember(orders) { orders.count { it.status == "تم التسليم" } }
    val filteredOrders = remember(orders, selectedOrderFilter) {
        if (selectedOrderFilter == "الكل") orders
        else orders.filter { it.status == selectedOrderFilter }
    }

    val createBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri: Uri? ->
        if (uri != null) {
            onExportBackupToUri(uri)
        }
    }

    val openBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            onRestoreBackupFromUri(uri)
        }
    }

    val imagePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            pickedImagePath = onPickAndSaveImage(uri)
        }
    }

    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "لوحة تحكم المالك",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold
                )
                OutlinedButton(onClick = onLogoutOwner) {
                    Text("خروج من وضع المالك")
                }
            }
        }

        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "النسخ الاحتياطي وتصدير البيانات",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "احفظ نسخة كاملة من المنتجات والطلبات على هاتفك أو شاركها، واستعدها في أي وقت.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Button(
                        onClick = {
                            val stamp = SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date())
                            createBackupLauncher.launch("beetak_ashal_backup_$stamp.json")
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("💾 حفظ نسخة احتياطية على الهاتف (JSON)")
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = onShareBackupText,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("📤 مشاركة النسخة")
                        }
                        OutlinedButton(
                            onClick = {
                                openBackupLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("📥 استعادة نسخة")
                        }
                    }
                }
            }
        }

        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "أمان رمز دخول المالك",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    OutlinedTextField(
                        value = newPinInput,
                        onValueChange = {
                            newPinInput = it
                            pinFeedback = null
                        },
                        label = { Text("رمز الدخول الجديد (4 خانات على الأقل)") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = confirmPinInput,
                        onValueChange = {
                            confirmPinInput = it
                            pinFeedback = null
                        },
                        label = { Text("تأكيد الرمز الجديد") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    pinFeedback?.let { msg ->
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Button(
                        onClick = {
                            val trimmed = newPinInput.trim()
                            when {
                                trimmed.length < 4 -> pinFeedback = "يجب أن يتكون الرمز من 4 خانات على الأقل."
                                trimmed != confirmPinInput.trim() -> pinFeedback = "الرمزان غير متطابقين."
                                else -> {
                                    onChangeOwnerPin(trimmed)
                                    newPinInput = ""
                                    confirmPinInput = ""
                                    pinFeedback = "تم حفظ الرمز الجديد بنجاح."
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("تحديث رمز المالك")
                    }
                }
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = "ملخص المبيعات والإيرادات",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onPrimaryContainer
                    )
                    Text(
                        text = "إجمالي قيمة الطلبات: $totalSalesEgp جنيه",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "إجمالي المبيعات المسلمة: $deliveredSalesEgp جنيه ($deliveredCount طلب مسلم)",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onPrimaryContainer
                    )
                    Text(
                        text = "إجمالي عدد الطلبات المسجلة: ${orders.size}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onPrimaryContainer
                    )
                }
            }
        }

        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "إضافة منتج جديد",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        ProductThumbnail(
                            imagePath = pickedImagePath,
                            contentDescription = "صورة المنتج الجديد",
                            modifier = Modifier.size(76.dp)
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            OutlinedButton(onClick = { imagePickerLauncher.launch("image/*") }) {
                                Text(if (pickedImagePath == null) "اختيار صورة من الهاتف" else "تغيير صورة المنتج")
                            }
                            if (pickedImagePath != null) {
                                TextButton(onClick = { pickedImagePath = null }) {
                                    Text("إزالة الصورة")
                                }
                            }
                        }
                    }

                    OutlinedTextField(
                        value = newName,
                        onValueChange = { newName = it },
                        label = { Text("اسم المنتج") },
                        modifier = Modifier.fillMaxWidth()
                    )

                    Text("تصنيف المنتج:", style = MaterialTheme.typography.labelLarge)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                    ) {
                        PRODUCT_CATEGORIES.forEach { category ->
                            FilterChip(
                                selected = newCategory == category,
                                onClick = { newCategory = category },
                                label = { Text(category) }
                            )
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = newPrice,
                            onValueChange = { newPrice = it },
                            label = { Text("السعر (جنيه)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = newStock,
                            onValueChange = { newStock = it },
                            label = { Text("الكمية") },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Button(
                        onClick = {
                            val priceVal = newPrice.toDoubleOrNull()
                            val stockVal = newStock.toIntOrNull()
                            if (newName.isNotBlank() && priceVal != null && priceVal >= 0 && stockVal != null && stockVal >= 0) {
                                onAddProduct(newName.trim(), priceVal, stockVal, newCategory, pickedImagePath)
                                newName = ""
                                newPrice = ""
                                newStock = ""
                                pickedImagePath = null
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("حفظ المنتج وإضافته للمتجر")
                    }
                }
            }
        }

        item {
            Text(
                text = "إدارة المنتجات (${products.size})",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
        }

        items(products, key = { it.id }) { p ->
            var editedPrice by remember(p.id, p.priceEgp) { mutableStateOf(p.priceEgp.toString()) }
            var editedStock by remember(p.id, p.stock) { mutableStateOf(p.stock.toString()) }
            var editedCategory by remember(p.id, p.category) { mutableStateOf(p.category) }

            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        ProductThumbnail(
                            imagePath = p.imagePath,
                            contentDescription = p.name,
                            modifier = Modifier.size(64.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(p.name, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            Text(
                                "التصنيف: ${p.category} • السعر: ${p.priceEgp} جنيه • الكمية: ${p.stock}",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        TextButton(onClick = { onDeleteProduct(p) }) {
                            Text("حذف", color = MaterialTheme.colorScheme.error)
                        }
                    }

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                    ) {
                        PRODUCT_CATEGORIES.forEach { category ->
                            FilterChip(
                                selected = editedCategory == category,
                                onClick = { editedCategory = category },
                                label = { Text(category) }
                            )
                        }
                    }

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = editedPrice,
                            onValueChange = { editedPrice = it },
                            label = { Text("السعر") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = editedStock,
                            onValueChange = { editedStock = it },
                            label = { Text("الكمية") },
                            modifier = Modifier.weight(1f)
                        )
                        Button(onClick = {
                            val priceVal = editedPrice.toDoubleOrNull()
                            val stockVal = editedStock.toIntOrNull()
                            if (priceVal != null && priceVal >= 0 && stockVal != null && stockVal >= 0) {
                                onUpdateProduct(p.id, priceVal, stockVal, editedCategory)
                            }
                        }) {
                            Text("حفظ")
                        }
                    }
                }
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "سجل الطلبات والمبيعات (${filteredOrders.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                ) {
                    ORDER_STATUS_FILTERS.forEach { statusFilter ->
                        FilterChip(
                            selected = selectedOrderFilter == statusFilter,
                            onClick = { selectedOrderFilter = statusFilter },
                            label = { Text(statusFilter) }
                        )
                    }
                }
            }
        }

        if (filteredOrders.isEmpty()) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                    Text(
                        text = "لا توجد طلبات ضمن التصنيف "$selectedOrderFilter".",
                        modifier = Modifier.padding(14.dp),
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }

        items(filteredOrders, key = { it.id }) { order ->
            val mapUri = extractGpsUri(order.addressPin)
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text("طلب #${order.id} • ${order.customerName} (${order.phone})", fontWeight = FontWeight.Bold)
                    if (order.itemsSummary.isNotBlank()) {
                        Text(
                            text = "المنتجات: ${order.itemsSummary}",
                            style = MaterialTheme.typography.bodySmall,
                            color = Color(0xFF1F2937)
                        )
                    }
                    Text("العنوان: ${order.addressPin}", style = MaterialTheme.typography.bodySmall)
                    if (mapUri != null) {
                        OutlinedButton(
                            onClick = { onOpenMapLocation(mapUri) },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.padding(top = 2.dp)
                        ) {
                            Text("🗺️ فتح موقع GPS على الخريطة")
                        }
                    }
                    Text("الدفع: ${order.paymentMethod} • الإجمالي: ${order.totalEgp} جنيه", style = MaterialTheme.typography.bodySmall)
                    Text("الحالة: ${order.status}", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 6.dp)) {
                        Button(onClick = { onUpdateOrderStatus(order.id, "قيد التجهيز") }) {
                            Text("قيد التجهيز")
                        }
                        OutlinedButton(onClick = { onUpdateOrderStatus(order.id, "تم التسليم") }) {
                            Text("تم التسليم")
                        }
                    }
                }
            }
        }
    }
}
