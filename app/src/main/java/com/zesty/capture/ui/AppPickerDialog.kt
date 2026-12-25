// Kotlin, Android 8+, bottom sheet app picker
package com.zesty.capture.ui

import android.content.Context
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.zesty.capture.core.AppEntry
import com.zesty.capture.core.AppLoader
import com.zesty.capture.core.Prefs
import com.zesty.capture.databinding.DialogSelectAppBinding
import com.zesty.capture.databinding.ItemAppBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

object AppPickerDialog {
    fun show(ctx: Context, owner: LifecycleOwner, prefs: Prefs, onPick: (AppEntry) -> Unit) {
        val dlg = BottomSheetDialog(ctx)
        val b = DialogSelectAppBinding.inflate(LayoutInflater.from(ctx))
        dlg.setContentView(b.root)

        var all: List<AppEntry> = emptyList()
        val adapter = Adapter { dlg.dismiss(); onPick(it) }
        b.rvApps.layoutManager = LinearLayoutManager(ctx)
        b.rvApps.adapter = adapter
        b.swSystem.isChecked = prefs.showSystemApps

        fun applyFilter() {
            val q = b.etSearch.text.toString().trim().lowercase()
            adapter.submit(if (q.isEmpty()) all else all.filter { it.label.lowercase().contains(q) || it.pkg.lowercase().contains(q) })
        }

        fun load() {
            b.pbApps.visibility = View.VISIBLE
            val lifecycle = (owner as? androidx.fragment.app.Fragment)?.viewLifecycleOwner ?: owner
            lifecycle.lifecycleScope.launch {
                all = withContext(Dispatchers.IO) { AppLoader.load(ctx, prefs.showSystemApps) }
                b.pbApps.visibility = View.GONE
                applyFilter()
            }
        }

        b.swSystem.setOnCheckedChangeListener { _, on -> prefs.showSystemApps = on; load() }
        b.etSearch.addTextChangedListener(SimpleWatcher { applyFilter() })
        load()
        dlg.show()
    }

    private class Adapter(val onClick: (AppEntry) -> Unit) : RecyclerView.Adapter<Adapter.VH>() {
        private var items: List<AppEntry> = emptyList()
        fun submit(l: List<AppEntry>) { items = l; notifyDataSetChanged() }
        class VH(val b: ItemAppBinding) : RecyclerView.ViewHolder(b.root)
        override fun onCreateViewHolder(p: ViewGroup, t: Int) = VH(ItemAppBinding.inflate(LayoutInflater.from(p.context), p, false))
        override fun getItemCount() = items.size
        override fun onBindViewHolder(h: VH, i: Int) {
            val e = items[i]
            h.b.ivIcon.setImageDrawable(e.icon); h.b.tvLabel.text = e.label; h.b.tvPkg.text = e.pkg
            h.b.root.setOnClickListener { onClick(e) }
        }
    }
}

class SimpleWatcher(private val f: () -> Unit) : android.text.TextWatcher {
    override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
    override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) { f() }
    override fun afterTextChanged(s: android.text.Editable?) {}
}
