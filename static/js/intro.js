
document.addEventListener("DOMContentLoaded", () => {

    const introScreen = document.querySelector(".intro-screen");

    if (!introScreen) {
        return;
    }

    let transitionStarted = false;

    // Reset intro whenever the page is shown,
    // including when returning through browser Back.
    window.addEventListener("pageshow", () => {
        introScreen.classList.remove("powering-off");
        transitionStarted = false;
    });

    document.addEventListener("keydown", (event) => {

        if (event.key !== "Enter") {
            return;
        }

        if (transitionStarted) {
            return;
        }

        transitionStarted = true;

        introScreen.classList.add("powering-off");

        setTimeout(() => {
            window.location.href = "/dashboard";
        }, 1200);

    });

});
