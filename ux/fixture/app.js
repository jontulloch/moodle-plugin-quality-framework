'use strict';
const filter = document.querySelector('#filter');
const cards = [...document.querySelectorAll('article')];
filter.addEventListener('change', () => {
    let count = 0;
    for (const card of cards) {
        card.hidden = filter.value !== 'all' && card.dataset.category !== filter.value;
        if (!card.hidden) count++;
    }
    document.querySelector('#status').textContent = count + (count === 1 ? ' comment' : ' comments');
});
