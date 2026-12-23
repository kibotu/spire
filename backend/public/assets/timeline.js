// Timeline charts: events per hour of day and events per type, drawn with the
// self-hosted d3 (assets/d3.min.js, pinned - see handover.md) from data the
// server embeds in the page. Nothing is fetched, nothing is invented. The
// event table is server-rendered and is the substance; these are the shape.
// With JS off there are no charts and nothing breaks.
(() => {
    const el = document.getElementById('timeline-chart-data');
    if (!el) return; // no device window, or the script tag is absent: nothing to draw
    const data = JSON.parse(el.textContent);

    // Events per hour of day: 24 bars, one per UTC hour, labels every fourth.
    const hours = document.getElementById('chart-hours');
    if (hours) {
        const W = 720, H = 150, pad = { top: 10, right: 10, bottom: 22, left: 10 };
        const svg = d3.select(hours).append('svg')
            .attr('viewBox', '0 0 ' + W + ' ' + H)
            .attr('preserveAspectRatio', 'xMidYMid meet');
        const peak = Math.max(1, d3.max(data.hours, (d) => d.count));
        const x = d3.scaleBand().domain(data.hours.map((d) => d.hour)).range([pad.left, W - pad.right]).padding(0.25);
        const y = d3.scaleLinear().domain([0, peak]).range([H - pad.bottom, pad.top]);
        svg.append('g').selectAll('rect').data(data.hours).join('rect')
            .attr('class', 'chart-bar')
            .attr('x', (d) => x(d.hour))
            .attr('width', x.bandwidth())
            .attr('y', (d) => y(d.count))
            .attr('height', (d) => (d.count === 0 ? 0 : Math.max(2, y(0) - y(d.count))))
            .append('title').text((d) => String(d.hour).padStart(2, '0') + ':00-' + String(d.hour).padStart(2, '0') + ':59 · ' + d.count);
        svg.append('g').selectAll('text').data(data.hours.filter((d) => d.hour % 4 === 0)).join('text')
            .attr('class', 'chart-label')
            .attr('x', (d) => x(d.hour) + x.bandwidth() / 2)
            .attr('y', H - 6)
            .attr('text-anchor', 'middle')
            .text((d) => String(d.hour).padStart(2, '0'));
    }

    // Events per type: one horizontal bar per type, most common first.
    const types = document.getElementById('chart-types');
    if (types && data.types.length > 0) {
        const rowH = 24, W = 720, pad = { top: 8, right: 46, bottom: 8, left: 190 };
        const H = data.types.length * rowH + pad.top + pad.bottom;
        const svg = d3.select(types).append('svg')
            .attr('viewBox', '0 0 ' + W + ' ' + H)
            .attr('preserveAspectRatio', 'xMidYMid meet');
        const peak = Math.max(1, d3.max(data.types, (d) => d.count));
        const x = d3.scaleLinear().domain([0, peak]).range([pad.left, W - pad.right]);
        const rows = svg.append('g').selectAll('g').data(data.types).join('g')
            .attr('transform', (d, i) => 'translate(0,' + (pad.top + i * rowH) + ')');
        rows.append('rect')
            .attr('class', 'chart-bar')
            .attr('x', pad.left)
            .attr('width', (d) => Math.max(2, x(d.count) - pad.left))
            .attr('y', 4)
            .attr('height', rowH - 10)
            .append('title').text((d) => d.type + ' · ' + d.count);
        rows.append('text')
            .attr('class', 'chart-type')
            .attr('x', 4)
            .attr('y', rowH / 2 + 2)
            .text((d) => d.type);
        rows.append('text')
            .attr('class', 'chart-label')
            .attr('x', (d) => Math.max(pad.left + 6, x(d.count) + 6))
            .attr('y', rowH / 2 + 2)
            .text((d) => d.count);
    }
})();
